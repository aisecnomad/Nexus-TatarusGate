# Database failover

> **Today:** the automatic failover and its fencing controller are not built;
> `tatarus-postgres-replay` rehearses the fenced promotion in a test, and
> production still needs a fault-independent fencing controller
> ([Read this first](README.md#read-this-first)). Until then the platform
> on-call fences and promotes by hand with the commands below.

## Trigger

Loss of the primary

No alert exists yet. Start this runbook when writes to the PostgreSQL primary
fail, when the primary's host or zone is lost, or when commits stall waiting
for standby acknowledgment (sessions whose `wait_event` is `SyncRep`).

## Owner

Automatic, then platform on-call

In the specification the failover is automatic and the platform on-call owns
what follows. Today there is no automatic part: the platform on-call owns all
of it.

## Target

60 seconds

From the loss of the primary until a new primary accepts writes, with no
data lost.

## What stops while it runs

New trees, approvals and Registry changes. Live trees count as tainted

Trees already live keep running on replica reads. Kills keep working: the
revocation authority's journal does not live in this database.

## Steps

1. Set the variables for this incident.

   ```bash
   export DB_HOSTS=pg-0.pg,pg-1.pg,pg-2.pg     # every member of the cluster, comma-separated
   export DB_NAME=tatarus
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Find out whether any member accepts writes. A row ending in `f` names a
   writable primary; go to step 6. No row means there is no primary: go on.

   ```bash
   psql "host=$DB_HOSTS dbname=$DB_NAME target_session_attrs=read-write connect_timeout=5" \
     -Atc 'SELECT inet_server_addr(), pg_is_in_recovery()'
   ```

3. Not yet available: automatic failover with fencing, in under 60 seconds.
   Instead, the platform on-call fences and promotes by hand (steps 4 and 5),
   in the order the rehearsal in `tatarus-postgres-replay` proves.

4. Manual: fence the old primary first. Stop it, isolate its host or detach
   its storage, and confirm that it cannot accept a write. Promoting a standby
   while the old primary can still accept writes splits the database, and
   writes to one side are lost.

5. Promote the synchronous standby that has replayed the most. List each
   member's replay position, then promote the one with the highest position
   and set its synchronous standbys.

   ```bash
   for HOST in ${DB_HOSTS//,/ }; do
     psql "host=$HOST dbname=$DB_NAME connect_timeout=5" -Atc "SELECT '$HOST', pg_is_in_recovery(), pg_last_wal_replay_lsn()"
   done
   export NEW_PRIMARY=pg-1.pg                          # the standby with the highest replay position
   export SYNC_STANDBYS='ANY 1 (pg_2)'                 # the remaining synchronous standbys, by application_name
   psql "host=$NEW_PRIMARY dbname=$DB_NAME" -Atc 'SELECT pg_promote()'
   psql "host=$NEW_PRIMARY dbname=$DB_NAME" -c "ALTER SYSTEM SET synchronous_standby_names = '$SYNC_STANDBYS'" -c 'SELECT pg_reload_conf()'
   ```

6. Check that the standbys stream to the new primary, and look for commits
   stuck waiting for a standby.

   ```bash
   psql "host=$DB_HOSTS dbname=$DB_NAME target_session_attrs=read-write" \
     -Atc 'SELECT application_name, state, sync_state FROM pg_stat_replication ORDER BY 1'
   psql "host=$DB_HOSTS dbname=$DB_NAME target_session_attrs=read-write" \
     -Atc "SELECT pid, now() - xact_start FROM pg_stat_activity WHERE wait_event = 'SyncRep'"
   ```

   Manual: end a stuck session with `SELECT pg_terminate_backend(<pid>)`, not
   `pg_cancel_backend`. Its transaction is already committed on the primary
   and not yet acknowledged by a standby; terminating also frees the
   connection.

7. Not yet available: counting live trees as tainted and rebuilding the
   volatile caches after the failover, which gateways do on their own in the
   specification. The rebuild exists as a library function
   (`VolatileReplayCache::rebuild_after_failover` in `tatarus-state-store`),
   and no gateway runs yet. Instead, record this as open in the incident
   record so that the drill checks it once gateways exist.

8. Manual: if the database was restored from a backup rather than failed
   over, apply every revocation entry recorded after the backup was taken
   before any high-impact call or new delegation is served
   ([When parts are missing](../spec/architecture.md#when-parts-are-missing)).
   Today the authority's journal is a file apart from PostgreSQL, so a
   restore does not roll back kills; check that this still holds for your
   deployment.

## Exit check

A member accepts writes, the standbys stream to it, no session is stuck in
`SyncRep`, and the old primary is fenced:

```bash
psql "host=$DB_HOSTS dbname=$DB_NAME target_session_attrs=read-write connect_timeout=5" \
  -Atc 'SELECT inet_server_addr(), pg_is_in_recovery()'
psql "host=$DB_HOSTS dbname=$DB_NAME target_session_attrs=read-write" \
  -Atc "SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'SyncRep'"
```

The first prints the new primary and `f`; the second prints `0`. Record the
time from the loss of the primary to the first write the new primary
accepted.

## Drill record

Unconfirmed: no drill has run. The fault-injection drill, one per dependency
and every release ([Drills](../deployment.md#drills)), covers the primary's
row of the dependency table; no fault-injection test exists yet, and the
rehearsal in `tatarus-postgres-replay` runs on one machine. Record each run
below (`OPS-046`); a miss changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Writable after | Data lost | Target met | Record |
|---|---|---|---|---|---|---|
