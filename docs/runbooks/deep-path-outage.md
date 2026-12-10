# Deep-path outage

> **Today:** this is a Phase 3b procedure. The deep-path service and its
> auditor are not built; the rule for what happens to a high-impact call
> while the deep path is down exists as a library function
> (`handle_deep_path_outage` in `tatarus-inspection`)
> ([Read this first](README.md#read-this-first)). The steps say what each part
> must achieve and how to do it by hand until then.

## Trigger

The deep-path availability alert

No such alert exists yet. Its signals are the deep path's latency against its
deadlines (1,000 ms inline, 2,000 ms hold), its share of pending verdicts and
its shed counts. Until the alert exists, start this runbook when deep-path
verdicts stop arriving within those deadlines.

The deep path can be slow or down, and calls fare differently in each; the
steps are the same. Slow: a verdict misses its deadline. Down: the deep-path
service does not answer at all. What stops, below, says what each does to a
call.

## Owner

Platform on-call

The platform on-call cannot be a key custodian.

## Target

Capacity restored or auditor swapped in 30 minutes

From the alert (`PAGED_AT`) until deep-path verdicts arrive within their
deadlines again.

## What stops while it runs

High-impact calls beyond the approval fallback

While the deep path is down, a high-impact call goes to human approval as
long as the approver group's queue is under its limit, and gets 503 with
`Retry-After` after that or where no approver is configured. It is never
waved through because the deep path is unavailable. Approval works as it
always does ([Who may approve](../spec/architecture.md#who-may-approve)):
an action on a user's own data goes to that user, not to a group; the
per-agent, per-user and per-team request limits refuse a call before a
group's queue fills; and a call that no one on the rota may approve is
refused at once with `approver_unavailable`. While the deep path is
only slow, a high-impact call is held for 2,000 ms and then gets a pending
ticket, which resolves when the verdict lands or expires and is denied.

A call that is not high-impact is affected only when the router sends it to
the deep path. It then goes on with the fast path's checks alone, and its
tree is marked as having taken in untrusted content. In a tree so marked,
later calls that change state need human approval, apart from a narrow
exemption for additive writes inside the task's scope
([Taint](../spec/architecture.md#taint)), so these trees add to the
approvers' queues as well. The mark only accumulates: it outlasts the
outage, until the tree ends. Calls in trees the outage did not mark are not
affected.

## Steps

1. Record when work starts. The target runs from `PAGED_AT`.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Manual: tell the rota leads of the approver groups that high-impact calls,
   and state-changing calls from trees the outage marked, are coming to them
   for approval while the deep path is out. Tell security operations of the
   outage and when it began. Expect the approval-pressure alert. Security
   operations, not this runbook, decide whether a pressure alert during the
   outage comes from it or is an [approval flood](approval-flood.md): an
   outage is cover a flood could use.

3. Not yet available: restoring the deep path's capacity. No deep-path
   service is built. Instead, if your deployment runs an auditor service,
   restore its capacity by its own means (restart it, or add replicas within
   its reserved capacity) and record the time.

4. Not yet available: swapping the auditor. A replacement must be a
   registered model from a different family than the agents it audits
   (`verify_distinct_model_family` in `tatarus-inspection`) and must have met
   the quality bar before admission. Instead, switch only to an auditor that
   is already admitted for these routes; never to one chosen during the
   outage.

## Exit check

Deep-path verdicts arrive within their deadlines again, within 30 minutes of
`PAGED_AT`, and the rota leads and security operations have been told the
fallback has ended. Tell the rota leads too that trees the outage marked
still need approval for their state-changing calls until they end. Record
which of the two actions restored it and when.

## Drill record

Unconfirmed: no drill has run. No drill in the schedule
([Drills](../deployment.md#drills)) times this runbook's 30-minute target.
The fault-injection drill, one per dependency and every release, checks what
the deep path's row of the dependency table says happens while it is out
(`OPS-079`), not how long restoring it takes, and no fault-injection test
exists yet. Until a drill stops the deep path and times its return, as
`OPS-078` describes, the target stays unconfirmed. Record each run below,
timed from `paged-at` (`OPS-046`); a miss changes the steps or the target
(`OPS-047`).

| Date | Where | Run by | Restored after | How | Target met | Record |
|---|---|---|---|---|---|---|
