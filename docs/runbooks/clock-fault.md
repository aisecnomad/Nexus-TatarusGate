# Clock fault

> **Today:** no node reports its skew yet, and no enforcement point runs that
> could mark itself stale ([Read this first](README.md#read-this-first)). A
> watcher shows the fault: `tatarusctl watch` refuses a heartbeat whose
> signed time is more than 500 ms from the host's clock, which step 2 uses.

## Trigger

A node reports skew above 500 ms

The node compares its clock with the time in the revocation service's signed
heartbeat. Past 500 ms it marks itself stale. On a host with `tatarusctl` and
a watcher configuration, the same check shows as `heartbeat clock skew` on
the watcher's error output.

## Owner

Platform on-call

The platform on-call cannot be a key custodian.

## Target

Node drained in 5 minutes

From the page until no enforcement point serves from the host.

## What stops while it runs

That node, which is already stale

The node already refuses what a stale node refuses, before anyone acts.
Draining its host also moves every other pod on it, so the clients of those
pods reconnect elsewhere. No other node stops.

## Steps

1. Set the variables for this incident.

   ```bash
   export K8S_NODE=worker-3                     # the Kubernetes node whose clock is wrong
   export WATCH_CONFIG=/etc/tatarus/watcher.json
   export PROBE_TENANT=tatarus-drill            # a tenant no one kills; the probe reads freshness
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Confirm the skew from the host itself, if it has `tatarusctl` and a
   watcher configuration. Each run keeps its own files, so a later run does
   not overwrite the one that confirmed the fault.

   ```bash
   PROBE="$EVIDENCE_DIR/clock-probe-$(date -u +%Y%m%dT%H%M%SZ)"
   timeout 15 tatarusctl watch --network-config "$WATCH_CONFIG" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
     --tenant "$PROBE_TENANT" --kind transaction --value clock-probe \
     > "$PROBE.jsonl" 2> "$PROBE.err"
   echo "skew refusals: $(grep -c 'heartbeat clock skew' "$PROBE.err"), last status: $(tail -n 1 "$PROBE.jsonl" | jq -r '.status')"
   ```

   A refusal means a signed heartbeat reached the host more than 500 ms from
   the time it carries. The clock is within 500 ms only when there is no
   refusal and the last status is `clear`, which a watcher reaches only by
   accepting a heartbeat. A watcher that reaches no authority refuses
   nothing either, and stays `unavailable`; its errors are in the `.err`
   file. A clock off by more than an SVID's lifetime fails sooner: the
   watcher stops at once with `the leaf certificate has already expired` or
   `the leaf certificate is not valid yet`, and prints no status. A host
   without `tatarusctl` and a watcher configuration cannot show `clear`
   either, so step 5 cannot return it: provide both for the check, or keep
   the host cordoned.

   A heartbeat that arrives more than 500 ms late is refused in the same
   way. So if the host's clock agrees with its time source (with chrony,
   `chronyc tracking` shows the offset), the delay is on the network path to
   the authority, not in the clock. If several hosts whose clocks agree with
   their time sources all show refusals, suspect the authority's clock or
   its path, and do not drain them for it.

3. Not yet available: knowing that each enforcement point's receipt spool on
   the host has drained to the Audit Ledger, which is not built. Draining
   deletes the data of `emptyDir` volumes. Instead, if a spool is on such a
   volume, copy it off first, as in step 4 of
   [Suspected compromise of an enforcement point](suspected-compromise-of-an-enforcement-point.md).

4. Drain the host. The node's own graceful drain takes up to 10 minutes,
   which would miss the 5-minute target, so the grace period here is 4
   minutes: streams still open then are cut, and their clients reconnect to
   healthy nodes.

   ```bash
   kubectl cordon "$K8S_NODE"
   kubectl drain "$K8S_NODE" --ignore-daemonsets --delete-emptydir-data --grace-period=240 --timeout=5m
   ```

5. Manual: fix the host's time source (NTS, RFC 8915), or the network path
   if step 2 found the delay there, then repeat step 2 until it shows no
   refusal and a `clear` status. Only then return the host to service. The
   command below reads the last run of step 2 in this shell, and uncordons
   the host only if that run passed.

   ```bash
   test "$(tail -n 1 "$PROBE.jsonl" | jq -r '.status')" = clear \
     && ! grep -q 'heartbeat clock skew' "$PROBE.err" \
     && kubectl uncordon "$K8S_NODE"
   ```

## Exit check

Within 5 minutes of the page, no pod other than a DaemonSet's runs on the
host:

```bash
kubectl get pods --all-namespaces --field-selector "spec.nodeName=$K8S_NODE" --output wide
```

Before the host is uncordoned, the last run of step 2 shows no skew
refusal and a last status of `clear`.

## Drill record

Unconfirmed: no drill has run. No drill in the schedule
([Drills](../deployment.md#drills)) exercises this runbook, so its target
stays unconfirmed until one does (`OPS-046`). Record each run below; a miss
changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Drained after | Target met | Record |
|---|---|---|---|---|---|
