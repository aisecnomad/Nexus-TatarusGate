# Run a deep-path admission queue

Use one serialized `tatarus_inspection::admission::AuditQueue` per shard.
Provision independent workers for high-impact, tainted and other traffic.
Set a measured service-time estimate per pool, including transport time.
Configure explicit tenant reservations, weights and limits in each pool.
The sum of reservations cannot exceed that pool's worker count. Spare
slots are lent to backlogged tenants by weight. A returning tenant takes
priority at the next worker release. In-flight work is never preempted.
Bound worker runtime independently of the ticket lifetime.

1. Resolve the namespace, tree, action classes and route from authenticated
   state. Mint a unique ticket over the canonical bytes with a lifetime
   of at most 15 minutes. Retain the bounded auditor view under the same
   namespace, ticket ID and request digest. Never take these from a model.
2. Submit the ticket with the current taint and route. Fast path still
   requires the ordinary policy and inspection checks. For inline shedding
   or timeout, commit the returned taint before any effect. If that fails,
   block. For a hold, return audit_pending on projected or actual timeout
   only if the ticket was stored. An admission error blocks dispatch.
3. Take an assignment only when its worker can start. Resolve the exact
   bound view. Return the private assignment and raw response to `finish`.
   Malformed verdicts require approval. A missing answer never authorizes
   dispatch. Enforce the request timeout even when the worker never returns.
   Discard late inline answers and never execute an inline fallback twice.
4. The inspection outcome alone grants no authority. Before redemption
   recheck the live token, revocation, policy and taint at gates 2 and 5.
   Supply the authenticated tenant and tree. Dispatch only the stored
   bytes, once. A promoted approval must follow the signed approval flow.

This is an in-process queue. Losing the shard loses pending work. Keep
retries on the same shard, reject unknown tickets and never reconstruct
them from client input. A replicated service needs transactional ticket
storage, fencing and receipt reconciliation before enabling failover.
Watch queue age, deadline misses, shed counts, worker loss and tenant
shares per pool. Disable new admission and drain or invalidate pending
tickets before rollback. Keep high-impact operations blocked if their
auditor is unavailable.

Run `cargo test --locked -p tatarus-inspection --test admission` for the
router, capacity, expiry and single-use checks. Verify latency, quality
and throughput against the deployed inference service separately.
