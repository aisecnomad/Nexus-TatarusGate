# Revocation partition

> **Today:** the revocation authority and its watchers are built
> (`tatarusctl serve` and `watch`), so freshness can be probed and the
> authority repaired with the commands below. No enforcement point or Token
> Service reads freshness or the kill list yet, so a stale cluster refuses
> nothing today. Failing over to another replica and partition mode are not
> built ([Read this first](README.md#read-this-first)).

## Trigger

The sustained-partition page, at 30 seconds of staleness

No page exists yet: the freshness ladder's thresholds are defined in
`tatarus-revocation`, but nothing alerts on them. Until it does, the sign is
a watcher that has reported `unavailable` for 25 seconds, with `revocation
stream disconnected` or `revocation pull failed` on its error output. A
watcher reports `unavailable` from 5 seconds of staleness, so 25 seconds
later the last heartbeat is 30 seconds old. `watch` prints no times: note
when you first saw `unavailable`. Thirty seconds applies to gateways;
sidecars that pull every 10 seconds, and hook daemons, have longer budgets
(`OPS-Q11`).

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

Today nothing stops: no gateway or Token Service reads freshness or the kill
list yet, so requests in a stale cluster go through as before, and a kill
stops nothing until its stopping move is taken
([Read this first](README.md#read-this-first)). Once enforcement points read
freshness, these calls stop on their own when the cluster goes stale, and
this runbook neither stops nor restarts them. In Release 1a a stale gateway
will also forward no write of any kind
([deviation D16](../kernel/deviations.md)), and at 15 minutes of staleness
the cluster is contained and every write stops. Other clusters are not
affected.

## Steps

1. Set the variables for this incident. `REVOCATION_CHECKPOINT` comes from
   the [setup](README.md#before-you-run-a-command): fetch it from the store
   it was saved to, not from the authority's host.

   ```bash
   export JOURNAL=/var/lib/tatarus/revocation/journal.jsonl   # the authority's --journal
   export LISTENER_CONFIG=/etc/tatarus/listener.json          # the authority's --network-config
   export WATCH_CONFIG=/etc/tatarus/watcher.json              # a watcher configuration on the affected side
   export PROBE_TENANT=tatarus-drill                          # a tenant no one kills; the probe reads freshness
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

   Steps 3 and 6 to 10 run on the authority's host, as the account the
   authority runs as. That account reaches the authority's sockets and owns
   its journal, and `tatarusctl` reads keys and the retained head only from
   files owned by the account running it. If this cluster has never saved a
   head, leave `--checkpoint` out of steps 3, 8 and 10, give step 7 the
   stand-in it builds, and record that the head was not pinned.

2. Probe freshness from the affected side, from a workload whose watcher
   configuration ([Phase 0](../phase-0.md)) names an identity on the
   authority's reader policy. The probe watches a transaction no one has
   killed, so its status shows freshness alone. Each run keeps its own
   files, so a later run does not overwrite the one the decision rests on.
   Record which hosts showed the staleness (the page names them, or the
   watcher that showed it): the exit check probes each of them.

   ```bash
   PROBE="$EVIDENCE_DIR/partition-probe-$(date -u +%Y%m%dT%H%M%SZ)"
   timeout 15 tatarusctl watch --network-config "$WATCH_CONFIG" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
     --tenant="$PROBE_TENANT" --kind transaction --value=partition-probe \
     > "$PROBE.jsonl" 2> "$PROBE.err"
   tail -n 1 "$PROBE.jsonl"
   awk '!seen[$0]++' "$PROBE.err"   # each error line once, in the order it first came
   ```

   Read the result in this order:

   - No status line: the watcher did not start. `$PROBE.err` opens with
     `Error:` and its causes, such as an SVID that has expired or is not yet
     valid, or a file this account does not own. Fix that and probe again.
   - A line ending in `heartbeat clock skew`: this host reaches the
     authority, but a heartbeat arrived more than 500 ms from the time it
     carries. Path delay or either clock can cause it, so check this host's
     clock against its time source (with chrony, `chronyc tracking`), and
     the authority host's the same way. If this host's clock is wrong,
     follow [Clock fault](clock-fault.md) instead. If the authority host's
     clock is wrong, fix its time source and stay in this runbook. If both
     are right, the path delays heartbeats: repair it (step 5).
   - `revocation authority returned 403 Forbidden`: this host reaches the
     authority, but its identity is not on the authority's reader policy.
     That is not a partition: probe from a workload that is on it.
   - `clear`: this host hears the authority. Look for the stale nodes
     elsewhere.
   - `revoked`: a kill matches the probe, so it cannot show freshness. Set
     `PROBE_TENANT` to a tenant no kill names, and probe again.
   - `unavailable` with `revocation transport failed`: this host cannot
     reach the authority's listener, or the TLS handshake fails. An expired
     SVID on either side looks the same as a cut path; step 3 checks the
     authority's.
   - `unavailable` with any other error: this host reaches the authority but
     cannot verify what it sends. Check that `AUTHORITY_KEY` and
     `FRESHNESS_KEY` are this cluster's, then go to step 3.

3. Check the authority itself, on its host. The first line shows whether any
   process holds the journal: the authority holds it for as long as it runs.
   A head written by the second means the authority serves and its journal
   verifies against the retained head.

   ```bash
   { flock -n 9 && echo "journal free: no authority runs on it" || echo "journal held: an authority runs on it"; } 9< "$JOURNAL"
   tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
     --checkpoint "$REVOCATION_CHECKPOINT" > "$EVIDENCE_DIR/authority-head-$(date -u +%Y%m%dT%H%M%SZ).json"
   ```

   A refusal prints `Error:` with a first line, then its `Caused by:` lines.
   Route it by them:

   - `file must be owned by the current account and protected from group
     and other writes`, `expected a regular file`, `public key must be 32
     bytes`, `invalid revocation checkpoint`, or a bare `No such file or
     directory (os error 2)`: the fault is in this shell's input, not in the
     authority. Fix the key, the retained head or the path, and run step 3
     again. Never stop the authority for these.
   - `cannot connect to revocation authority`, caused by `Permission denied
     (os error 13)`: this account cannot reach the sockets. Run step 3 as
     the authority's account.
   - `cannot connect to revocation authority`, caused by `Connection refused
     (os error 111)`, or by `No such file or directory` while the journal is
     free: the authority is not serving. Go to step 6. If the journal is
     held instead, `$AUTHORITY_DIR` is wrong: fix it and run step 3 again.
   - `journal has no revocation entries`, from a run without
     `--checkpoint`: the authority serves an empty journal, as healthy as a
     printed head, unless your records show a kill on this cluster. Then
     the journal was rolled back: go to step 6.
   - `wrong record domain or stream`: `CLUSTER` names a cluster other than
     the one this authority serves, which writes only its own. Fix it and
     run step 3 again.
   - `signature verification failed`: a key is not this authority's.
     Compare `AUTHORITY_KEY` and `FRESHNESS_KEY` with your record of this
     cluster's keys (`sha256sum` of each, against the fingerprints you
     keep). If one differs, fix it and run step 3 again. If both match, the
     authority signs with a key you did not pin: go to step 6, treat the
     journal as suspect, and tell security operations.
   - `replay has not reached the retained revocation checkpoint` or `entry
     differs from the retained revocation checkpoint`: run step 3 again
     without `--checkpoint`. If that prints a head, the cluster and keys are
     right and the journal disagrees with the retained head. If it refuses
     with `journal has no revocation entries`, the journal holds no kill,
     though the retained head records some. Either way, if the retained head
     is this cluster's, fetched from the store it was saved to, the journal
     was rolled back or rewritten: go to step 6, and treat the journal as
     suspect. If you are not sure where the retained head came from, find
     the right one before you stop anything.
   - Anything else, such as `heartbeat head does not match verified replay`,
     another record error, or a timeout: go to step 6, and treat the journal
     as suspect.

   A wrong cluster, key or retained head reads like a damaged journal, and
   step 6 stops the authority, which takes no kill while it is stopped. So
   only a refusal that the bullets above send there leads to it.

   A printed head does not test the network listener that the affected side
   uses. To tell a listener fault from a path fault, run step 2 from a
   workload near the authority, on its side of any network boundary. If that
   probe also fails with `revocation transport failed`, the listener is at
   fault. The authority logs nothing when its own SVID lapses, so check its
   certificate first:

   ```bash
   CERT=$(jq -r '.identity.certificate_chain // empty' "$LISTENER_CONFIG")
   [ -n "$CERT" ] && openssl x509 -noout -enddate -checkend 0 -in "$CERT"
   ```

   `Certificate will expire` here means it has already expired: renew it
   (the authority reloads its PEM files every 5 seconds), then repeat step 2.
   No output means the authority takes its SVID from the SPIRE Workload API:
   check the SPIRE agent on its host instead. If the certificate is valid,
   check that the authority runs with `--network-config` and listens on the
   configuration's `bind` address.

4. Manual: decide within 15 minutes of the page, and write the decision and
   its time in the incident record. Repair (steps 5 to 8) when the path or
   the authority can be fixed. Failing over and partition mode (step 9) are
   not available yet. Today the affected cluster refuses nothing while you
   decide: if a kill must hold before the repair ends, take its stopping
   move ([Read this first](README.md#read-this-first)). Once enforcement
   points read freshness, the cluster will refuse high-impact calls and new
   delegations until the decision takes effect.

5. Manual: repair the path. Restore the network path from the affected side
   to the authority's listener by your network's own means. Watchers
   reconnect on their own. Then repeat step 2.

6. Manual: repair the authority. Stop it through its supervisor, so that
   nothing restarts it while you work. Copy the journal before you touch
   anything; each run of this step keeps its own copy. Never create a new
   journal for an existing cluster: a missing journal is evidence, not a
   fault to paper over.

   ```bash
   COPY="$EVIDENCE_DIR/journal-$(date -u +%Y%m%dT%H%M%SZ).copy"
   { flock -n 9 && cp -p "$JOURNAL" "$COPY" && echo "journal free and copied"; } 9< "$JOURNAL"
   ```

   Go on only when it prints `journal free and copied`. If it prints
   nothing, a process still holds the journal: stop the authority first.

7. Only if the authority refused to start with `incomplete journal record`:
   remove the torn final line. The repair verifies every complete record and
   the retained head first, and refuses if either fails.

   ```bash
   tatarusctl repair-journal --journal "$JOURNAL" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --checkpoint "$REVOCATION_CHECKPOINT" \
     > "$EVIDENCE_DIR/repair-report-$(date -u +%Y%m%dT%H%M%SZ).json"
   ```

   The repair needs a head even on a cluster that has never saved one, and
   the empty head passes only when the torn line is the journal's only
   line. On such a cluster, run this instead. It gives the repair a stand-in
   built from the copy step 6 made: the head of its last complete record,
   or the empty head when it has none. A stand-in pins nothing: the repair
   still verifies every record, but cannot tell whether the journal lost
   kills.

   ```bash
   STANDIN="$EVIDENCE_DIR/unpinned-head-$(date -u +%Y%m%dT%H%M%SZ).json"
   [ -f "${COPY:?run step 6 first}" ] \
     && sed '$d' "$COPY" | tail -n 1 | jq -c '{sequence: .body.sequence, hash}' > "$STANDIN" \
     && { [ -s "$STANDIN" ] || echo '{"sequence":0,"hash":null}' > "$STANDIN"; } \
     && tatarusctl repair-journal --journal "$JOURNAL" --cluster "$CLUSTER" \
       --key "$AUTHORITY_KEY" --checkpoint "$STANDIN" \
       > "$EVIDENCE_DIR/repair-report-$(date -u +%Y%m%dT%H%M%SZ).json"
   ```

   The report gives the verified head and the number of bytes removed; the
   copy from step 6 keeps the bytes themselves. `journal already in use`
   means a process still holds the journal: go back to step 6. If the
   repair refuses for any other reason, or an unpinned repair's head is
   below the sequence of a kill your records show on this cluster, do not
   restart the authority: the journal is suspect (step 8 says where to go).

8. Remove the sockets the stopped authority left behind. The command holds
   the journal's lock while it removes them, so no authority can start on
   the journal meanwhile; it prints `sockets removed` only if none holds it.

   ```bash
   { flock -n 9 && rm -f "$AUTHORITY_DIR/subscribe.sock" "$AUTHORITY_DIR/pull.sock" "$AUTHORITY_DIR/operator.sock" \
       && echo "sockets removed"; } 9< "$JOURNAL"
   ```

   Manual: restart the authority through its supervisor, with the command
   line it ran with: the same journal, the same private signing keys, and
   `--checkpoint` naming its copy of the retained head, so that it refuses a
   journal rolled back past that head. That copy is on the host a fault may
   have rolled back, so first keep it as evidence and give it the head you
   fetched in step 1. If `cmp` reports a difference, record it: either a
   head was saved and not stored away, or the copy was changed. On a cluster
   that has never saved a head, skip this and restart without
   `--checkpoint`.

   ```bash
   export AUTHORITY_CHECKPOINT=/var/lib/tatarus/revocation/checkpoint.json   # the file its supervisor passes to --checkpoint
   cp -p "$AUTHORITY_CHECKPOINT" "$EVIDENCE_DIR/authority-checkpoint-$(date -u +%Y%m%dT%H%M%SZ).json"
   cmp "$REVOCATION_CHECKPOINT" "$AUTHORITY_CHECKPOINT" || cp "$REVOCATION_CHECKPOINT" "$AUTHORITY_CHECKPOINT"
   ```

   Never give the authority `$AUTHORITY_KEY` or `$FRESHNESS_KEY`: they are
   public keys, and `serve` accepts any 32-byte file as a signing key. With
   a public key it refuses an existing journal with `signature verification
   failed`, so check the key paths before you read that message as
   tampering. Then repeat step 2.

   The authority verifies its journal before it opens its sockets. If the
   restart is refused, route it by its first line:

   - `incomplete journal record`: a torn final line. Do step 7, then this
     step again.
   - `journal already in use`: a process still holds the journal. Go back
     to step 6.
   - `bind` and a socket's path, caused by `Address already in use (os
     error 98)`: the sockets are still there. Remove them again (above).
   - `file must be owned by the current account and protected from group
     and other writes`, `invalid revocation checkpoint`, or a bare `No such
     file or directory (os error 2)`: fix the input, as in step 3.
   - Anything else, once the key paths are right: the journal cannot be
     trusted, as when the repair in step 7 refused. Do not start the
     authority on a new journal. Escalate to the incident commander, who
     decides how to restore the cluster's kills; [Regional
     failover](regional-failover.md) re-issues a lost cluster's kills from a
     verified copy of its journal (its step 3).

9. Not yet available: failing over to another Revocation service replica,
   and partition mode. The authority is one process; replicas and consensus
   are integration work ([Phase 0](../phase-0.md)). Partition mode needs the
   global tier, an Enterprise component, and Release 1a has none (deviation
   D16); `tatarus-revocation-global` holds it as a library. Instead, repair
   (steps 5 to 8). Today nothing in the cluster refuses because it is stale,
   so a kill that must hold during the repair needs its stopping move.

10. Save a new retained head once the probe in step 2 shows `clear`, and
    store it away from the authority's host. It becomes the next
    `$REVOCATION_CHECKPOINT`.

    ```bash
    tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
      --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
      --checkpoint "$REVOCATION_CHECKPOINT" > "$EVIDENCE_DIR/new-checkpoint.json"
    ```

    On a cluster with no kill yet, it refuses with `journal has no
    revocation entries`: there is no head to save until the first kill.
    Record that, and save the first head after the first kill. Route any
    other refusal as in step 3.

## Exit check

The decision and its time are in the incident record, within 15 minutes of
the page. On each host recorded in step 2, with that host's watcher
configuration in `WATCH_CONFIG`, a probe from the affected side ends on
`clear`:

```bash
AFTER="$EVIDENCE_DIR/probe-after-$(hostname)-$(date -u +%Y%m%dT%H%M%SZ)"
timeout 15 tatarusctl watch --network-config "$WATCH_CONFIG" --cluster "$CLUSTER" \
  --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
  --tenant="$PROBE_TENANT" --kind transaction --value=partition-probe \
  > "$AFTER.jsonl" 2> "$AFTER.err"; rc=$?
if [ "$rc" -eq 124 ] && tail -n 1 "$AFTER.jsonl" | grep -q '"status":"clear"'; then echo FRESH; else echo "NOT FRESH (exit $rc)"; fi \
  | tee "$AFTER.verdict"
```

It prints `FRESH` only when the watcher ran until `timeout` stopped it and
its last line is `clear`.

And `$EVIDENCE_DIR/new-checkpoint.json` is stored away from the authority's
host, or, on a cluster with no kill yet, the incident record says that no
head was saved.

## Drill record

Unconfirmed: no drill has run. The revocation partition and partition mode
drill, twice a year ([Drills](../deployment.md#drills)), proves the ladder,
the page and the reconciliation report. Record each run below (`OPS-046`); a
miss changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Decision | Decided after | Target met | Record |
|---|---|---|---|---|---|---|
