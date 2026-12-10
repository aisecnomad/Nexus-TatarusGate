# Revocation partition

> **Today:** the revocation authority and its watchers are built
> (`tatarusctl serve` and `watch`), so freshness can be probed and the
> authority repaired with the commands below. Failing over to another replica
> and partition mode are not built
> ([Read this first](README.md#read-this-first)).

## Trigger

The sustained-partition page, at 30 seconds of staleness

No page exists yet: the freshness ladder's thresholds are defined in
`tatarus-revocation`, but nothing alerts on them. Until it does, the sign is
a watcher that reports `unavailable` for longer than 30 seconds, with
`revocation stream disconnected` or `revocation pull failed` on its error
output. Thirty seconds applies to gateways; sidecars that pull every 10
seconds, and hook daemons, have longer budgets (`OPS-Q11`).

## Owner

Platform on-call

The platform on-call cannot be a key custodian. Partition mode, if it is ever
chosen, needs two administrators besides.

## Target

A decision within 15 minutes: repair, fail over, or ask two administrators for partition mode

The clock starts at the page. The target is the decision, recorded with its
time, not the repair.

## What stops while it runs

High-impact calls and new delegations in the affected cluster

They stop on their own when the cluster goes stale; this runbook neither
stops nor restarts them. In Release 1a a stale gateway also forwards no write
of any kind ([deviation D16](../kernel/deviations.md)). At 15 minutes of
staleness the cluster is contained and every write stops. Other clusters are
not affected.

## Steps

1. Set the variables for this incident.

   ```bash
   export JOURNAL=/var/lib/tatarus/revocation/journal.jsonl               # the authority's --journal
   export WATCH_CONFIG=/etc/tatarus/watcher.json                          # a watcher configuration on the affected side
   export REVOCATION_CHECKPOINT=/var/lib/tatarus/checkpoints/latest.json  # the last independently retained head
   export PROBE_TENANT=tatarus-drill                                      # a tenant no one kills; the probe reads freshness
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Probe freshness from the affected side, on a host in the affected cluster
   that has a watcher configuration ([Phase 0](../phase-0.md)). The probe
   watches a transaction no one has killed, so its status shows freshness
   alone. Each run keeps its own files, so a later run does not overwrite
   the one the decision rests on.

   ```bash
   PROBE="$EVIDENCE_DIR/partition-probe-$(date -u +%Y%m%dT%H%M%SZ)"
   timeout 15 tatarusctl watch --network-config "$WATCH_CONFIG" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
     --tenant "$PROBE_TENANT" --kind transaction --value partition-probe \
     > "$PROBE.jsonl" 2> "$PROBE.err"
   tail -n 1 "$PROBE.jsonl"
   sort -u "$PROBE.err"
   ```

   Read the errors first. A line ending in `heartbeat clock skew` means this
   host reaches the authority, but a heartbeat arrived more than 500 ms from
   the time it carries. Such lines begin like those below, so check this
   host's clock against its time source (with chrony, `chronyc tracking`).
   If the clock is wrong, follow [Clock fault](clock-fault.md) instead. If it
   is right, the path delays heartbeats, or, when hosts with good clocks all
   show it, the authority's clock is wrong: stay in this runbook.

   Otherwise `clear` means this host hears the authority: look for the
   stale nodes elsewhere. `unavailable` with `revocation stream
   disconnected` or `revocation pull failed` means it cannot.

3. Check the authority itself, on its host. A head printed here means the
   authority serves and its journal verifies against the retained head, so
   the fault lies between it and the affected side.

   ```bash
   tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
     --checkpoint "$REVOCATION_CHECKPOINT" > "$EVIDENCE_DIR/authority-head.json"
   ```

   `cannot connect to revocation authority` means it is not serving: go to
   step 6. Any other refusal means the journal, a key or the checkpoint does
   not verify: also step 6, and treat the journal as suspect.

4. Manual: decide within 15 minutes of the page, and write the decision and
   its time in the incident record. Repair (steps 5 to 8) when the path or
   the authority can be fixed. Failing over and partition mode (step 9) are
   not available yet. Until a decision takes effect, nothing is waved through:
   the affected cluster already refuses high-impact calls and new
   delegations.

5. Manual: repair the path. Restore the network path from the affected side
   to the authority's endpoints by your network's own means, or restart a
   node that cannot reconnect: a node that cannot reach the service drains and
   restarts. Then repeat step 2.

6. Manual: repair the authority. Stop it through its supervisor, and make
   sure no `tatarusctl serve` process is left before you touch its files.
   Keep a copy of the journal first. Never create a new journal for an
   existing cluster: a missing journal is evidence, not a fault to paper over.

   ```bash
   pgrep -af 'tatarusctl serve'      # must list nothing before you go on
   cp -p "$JOURNAL" "$EVIDENCE_DIR/journal.copy"
   ```

7. Only if the authority refused to start with `incomplete journal record`:
   remove the torn final line. The repair verifies every complete record and
   the retained head first, and refuses if either fails.

   ```bash
   tatarusctl repair-journal --journal "$JOURNAL" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --checkpoint "$REVOCATION_CHECKPOINT" > "$EVIDENCE_DIR/repair-report.json"
   ```

   The report gives the verified head and the bytes removed. If the repair
   refuses, do not restart the authority: the journal is suspect, and the
   decision becomes an incident of its own.

8. Remove the sockets the stopped authority left behind, then restart it.

   ```bash
   rm -f "$AUTHORITY_DIR/subscribe.sock" "$AUTHORITY_DIR/pull.sock" "$AUTHORITY_DIR/operator.sock"
   ```

   Manual: restart the authority through its supervisor, with the same
   journal and keys and with `--checkpoint "$REVOCATION_CHECKPOINT"` on its
   command line, so that it refuses a journal rolled back past the retained
   head. Then repeat step 2.

9. Not yet available: failing over to another Revocation service replica,
   and partition mode. The authority is one process; replicas and consensus
   are integration work ([Phase 0](../phase-0.md)). Partition mode needs the
   global tier, an Enterprise component, and Release 1a has none (deviation
   D16); `tatarus-revocation-global` holds it as a library. Instead, repair
   (steps 5 to 8), and while the repair runs, leave the cluster refusing what
   a stale cluster refuses.

10. Save a new retained head once the probe in step 2 shows `clear`, and
    store it away from the authority's host. It becomes the next
    `$REVOCATION_CHECKPOINT`.

    ```bash
    tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
      --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
      --checkpoint "$REVOCATION_CHECKPOINT" > "$EVIDENCE_DIR/new-checkpoint.json"
    ```

## Exit check

The decision and its time are in the incident record, within 15 minutes of
the page. The probe from the affected side ends on `clear`:

```bash
timeout 15 tatarusctl watch --network-config "$WATCH_CONFIG" --cluster "$CLUSTER" \
  --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
  --tenant "$PROBE_TENANT" --kind transaction --value partition-probe > "$EVIDENCE_DIR/probe-after.jsonl"
tail -n 1 "$EVIDENCE_DIR/probe-after.jsonl"
```

And `$EVIDENCE_DIR/new-checkpoint.json` is stored away from the authority's
host.

## Drill record

Unconfirmed: no drill has run. The revocation partition and partition mode
drill, twice a year ([Drills](../deployment.md#drills)), proves the ladder,
the page and the reconciliation report. Record each run below (`OPS-046`); a
miss changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Decision | Decided after | Target met | Record |
|---|---|---|---|---|---|---|
