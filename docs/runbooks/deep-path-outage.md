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

## Owner

Platform on-call

The platform on-call cannot be a key custodian.

## Target

Capacity restored or auditor swapped in 30 minutes

From the alert until deep-path verdicts arrive within their deadlines again.

## What stops while it runs

High-impact calls beyond the approval fallback

While the deep path is down, a high-impact call goes to human approval as
long as the approver group's queue is under its limit, and gets 503 with
`Retry-After` after that or where no approver is configured. It is never
waved through because the deep path is unavailable. Other calls are not
affected.

## Steps

1. Record the start.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Manual: tell the rota leads of the approver groups that high-impact calls
   are coming to them for approval while the deep path is down. Expect the
   approval-pressure alert; when it comes from this outage rather than from
   one agent, it is not an [approval flood](approval-flood.md).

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
the alert, and the rota leads have been told the fallback has ended. Record
which of the two actions restored it and when.

## Drill record

Unconfirmed: no drill has run. The fault-injection drill, one per dependency
and every release ([Drills](../deployment.md#drills)), covers the deep path's
row of the dependency table; no fault-injection test exists yet. Record each
run below (`OPS-046`); a miss changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Restored after | How | Target met | Record |
|---|---|---|---|---|---|---|
