# Clock fault

| | |
|---|---|
| Trigger | A node reports clock skew above 500 ms against the signed heartbeat time (`OPS-080`, `REV-115`) |
| Owner | Platform on-call |
| Target | The node drained in 5 minutes |
| What stops while it runs | Only the node with the faulty clock. It marked itself stale when it detected the skew, so it is already refusing what a stale node refuses; no other node stops (`OPS-081`) |

The node has already protected the system by the time the page fires. The
runbook removes it from service so that its refusals do not become user
visible latency and failures, and finds out why its clock moved.

## Steps

1. Confirm which node and by how much. The node logs the skew it measured
   against the heartbeat, and the watch shows the node as stale.

   ```bash
   kubectl -n tatarus-gateway logs "$POD" --since=5m | grep -F 'heartbeat clock skew'
   ```

2. Drain the node. Cordon it so no new pods schedule, and evict the
   enforcement point so its traffic moves to healthy nodes. Live trees it
   served continue on the other nodes; nothing it held is lost, because a
   node holds no state of its own beyond its revocation copy.

   ```bash
   kubectl cordon "$NODE"
   kubectl -n tatarus-gateway delete pod "$POD" --grace-period=30
   ```

3. Find the cause. The node takes its time from Network Time Security
   sources (`REV-113`); a skew above 500 ms means either the NTS client lost
   every source or the hardware clock stepped.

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

- No pod on the node reports skew; the watch shows every gateway fresh.
- Time from the page to the eviction is recorded; the target is 5 minutes.

## Drill

Not scheduled separately. The kill drill's per-gateway latency report
(`REV-099`, `REV-100`) shows a stale or disconnected gateway in its own
count, so a clock fault that the page missed shows there within a minute.

## Not yet automated

The node's revocation copy (`tatarus-revocation-state`) refuses a heartbeat
whose signed issue time differs from the local clock by more than 500 ms,
so a node with a faulty clock accepts no fresh heartbeat and goes stale on
the ladder (`REV-114`, `REV-115`). The page itself is a deployment alert
rule over that refusal, tracked against `OPS-080`.
