# Clock fault

| | |
|---|---|
| Trigger | A node reports clock skew above 500 ms against the signed heartbeat time (`OPS-080`, `REV-115`) |
| Owner | Platform on-call |
| Target | The node drained in 5 minutes |
| What stops while it runs | Isolate the affected node. Check stale-state restrictions on each affected enforcement point (`OPS-081`). |

A rejected heartbeat cannot refresh the node. Verify isolation separately
because the previous heartbeat can remain valid until its freshness
budget expires.

## Steps

1. Correlate the heartbeat refusal with the affected node and time source.
   A synthetic watch shows its own revocation status. Use per-node clock
   telemetry for skew and freshness.

   ```bash
   kubectl -n tatarus-gateway logs "$POD" --since=5m | grep -F 'heartbeat clock skew'
   ```

2. Remove affected instances from traffic and cordon the node. Cordoning
   prevents new scheduling and leaves existing pods running.

   ```bash
   kubectl cordon "$NODE"
   ```

   Verify replacement capacity and preserve local receipts and state
   before eviction. Use the deployment's drain procedure respecting
   disruption budgets. Confirm all affected pods have left service.

3. Check authenticated time sources, host clock corrections and heartbeat
   transport delays. Investigate the issuer's time as well if more than one
   node is affected.

   ```bash
   ssh "$NODE" chronyc -N authdata
   ssh "$NODE" chronyc tracking
   ```

   A node with no authenticated source stays cordoned until it has one. A
   node whose clock stepped once and now tracks is uncordoned after an hour of
   good tracking.

4. Uncordon when the cause is fixed. The returning enforcement point starts
   unverified and joins the ladder only once it has a fresh heartbeat.

   ```bash
   kubectl uncordon "$NODE"
   ```

## Exit check

- Confirm healthy clocks and fresh heartbeats for every affected gateway.
- Time from the page to the eviction is recorded; the target is 5 minutes.

## Drill

Use a controlled clock fault on an isolated fixture. Verify heartbeat
rejection, degradation, isolation and recovery. A kill latency report
alone cannot diagnose a faulty clock.

## Not yet automated

The node's revocation copy (`tatarus-revocation-state`) refuses a heartbeat
whose signed issue time differs from the local clock by more than 500 ms,
so a node with a faulty clock accepts no fresh heartbeat and goes stale on
the ladder (`REV-114`, `REV-115`). The page itself is a deployment alert
rule over that refusal, tracked against `OPS-080`.
