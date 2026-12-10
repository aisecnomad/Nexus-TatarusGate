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
   export PGUSER=postgres                      # may promote, ALTER SYSTEM and reload, and reads every session (pg_read_all_stats)
   export PGSSLMODE=verify-full PGSSLROOTCERT=/etc/tatarus/postgres-ca.pem
   export PRIMARY_LOST_AT=                     # set: when the primary was lost, in UTC, like 2026-12-10T09:58:00Z
   if [ -s "${EVIDENCE_DIR:?}/paged-at" ] \
     && [[ ${PRIMARY_LOST_AT:?set PRIMARY_LOST_AT} =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] \
     && [ "$(date -u -d "$PRIMARY_LOST_AT" +%s)" -le "$(date -u -d "$(cat "$EVIDENCE_DIR/paged-at")" +%s)" ]; then
     [ -e "$EVIDENCE_DIR/primary-lost-at" ] || echo "$PRIMARY_LOST_AT" > "$EVIDENCE_DIR/primary-lost-at"
     [ -e "$EVIDENCE_DIR/started-at" ] || date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
     cat "$EVIDENCE_DIR/primary-lost-at"
   else
     echo "PRIMARY_LOST_AT must be a UTC time like 2026-12-10T09:58:00Z, no later than the page in $EVIDENCE_DIR/paged-at"
   fi
   ```

   Take `PRIMARY_LOST_AT` from monitoring, or from the old primary's last
   log line: the target runs from it, not from the page. It prints the time
   recorded, which a re-run never changes; if that is not the time you
   meant, correct it in the incident record, not by overwriting the file.

   The role must read every session's state: to any other role, the
   commits that wait for a standby in step 7 and the exit check look like
   none. Verifying the server's certificate matters because the members'
   answers choose the new primary, and a forged answer chooses wrong.

2. Find out whether any member accepts writes. Each member answers on its
   own, so a failure on your side cannot pass for a lost primary.

   ```bash
   for HOST in ${DB_HOSTS//,/ }; do
     psql "host=$HOST dbname=$DB_NAME connect_timeout=5" -Atc "SELECT '$HOST', pg_is_in_recovery()" || echo "$HOST: no answer"
   done
   ```

   A row ending in `f` names a writable primary: go to step 7. There is no
   primary only when every member that answers prints `t` and every member
   that does not is lost, its host or zone down. An authentication, name or
   database error is a fault on your side: fix it and run the check again.
   Fencing a primary that still serves stops every write for nothing.

3. Not yet available: automatic failover with fencing, in under 60 seconds.
   Instead, the platform on-call fences, promotes and repoints by hand
   (steps 4 to 6), in the order the rehearsal in `tatarus-postgres-replay`
   proves.

4. Manual: fence the old primary first. Stop it, isolate its host or detach
   its storage, and confirm that it cannot accept a write. Promoting a standby
   while the old primary can still accept writes splits the database, and
   writes to one side are lost. The fence must hold when a supervisor or a
   controller restarts the server: on Kubernetes a StatefulSet recreates a
   deleted pod on its old volume, so use your PostgreSQL operator's fencing,
   or keep the volume from attaching. Keep it fenced, and never start it on
   its old data again: it may hold commits that no standby received. Rebuild it as a
   standby of the new primary, with `pg_rewind` if the cluster runs with data
   checksums or `wal_log_hints = on`, otherwise from a fresh base backup, and
   keep the old data directory until the incident is closed.

5. Promote the standby that holds the most WAL. A standby can have received
   more WAL than it has replayed, and an acknowledged commit may exist only
   in the WAL a standby has received, so the listing shows both and compares
   the greater of the two, as a byte position in its last column. Run the
   listing twice, a
   few seconds apart: a standby that restarted may still be replaying WAL it
   holds, and its position grows until it has. Once no position changes,
   choose the member with the highest one: promoting another loses the
   commits only it holds.

   Promote only when the members that answered must hold every
   acknowledged commit. With `ANY k` or `FIRST k` of the old primary's `n`
   synchronous standbys, at least `n - k + 1` of those `n` must have
   answered the listing; otherwise a commit acknowledged only by members
   that did not answer may be on none that did. Wait for them, or have the
   incident commander accept that loss, and record the decision.

   Set the new primary's synchronous standbys while it is still a standby,
   then promote it. In that order no commit after the promotion is
   acknowledged without a standby: until one streams to the new primary
   (step 6), commits wait. The promotion runs only while the setting is in
   effect, and prints `t`; no row means it is not, so check the setting and
   run the command again.

   ```bash
   for HOST in ${DB_HOSTS//,/ }; do
     psql "host=$HOST dbname=$DB_NAME connect_timeout=5" -Atc "SELECT '$HOST', pg_is_in_recovery(), pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn(), pg_wal_lsn_diff(GREATEST(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()), '0/0')"
   done
   export NEW_PRIMARY=pg-1.pg                          # the standby with the highest position
   export SYNC_STANDBYS='ANY 1 (pg_2)'                 # the remaining synchronous standbys, by application_name
   psql "host=$NEW_PRIMARY dbname=$DB_NAME connect_timeout=5" -c "ALTER SYSTEM SET synchronous_standby_names = '$SYNC_STANDBYS'" -c 'SELECT pg_reload_conf()'
   psql "host=$NEW_PRIMARY dbname=$DB_NAME connect_timeout=5" -Atc "SELECT pg_promote() WHERE current_setting('synchronous_standby_names') <> ''"
   ```

   If no other standby is left, commits wait until step 4's rebuild of the
   old primary streams. Do not clear `SYNC_STANDBYS` to let them through: a
   commit would then be acknowledged while its data is on one node only.

6. Point every other standby at the new primary. Each keeps its own
   connection settings, such as its user and `application_name`; only the
   host changes. A member that is not in recovery is left alone, and one
   that cannot be reached, such as the fenced old primary, prints a
   connection error.

   ```bash
   for HOST in ${DB_HOSTS//,/ }; do
     [ "$HOST" = "$NEW_PRIMARY" ] && continue
     printf '%s\n' "SELECT format('ALTER SYSTEM SET primary_conninfo = %L', regexp_replace(current_setting('primary_conninfo'), '(^|\s)host=\S+', '\1host=' || :'new')) WHERE pg_is_in_recovery() \gexec" 'SELECT pg_reload_conf() WHERE pg_is_in_recovery();' \
       | psql "host=$HOST dbname=$DB_NAME connect_timeout=5" -v new="$NEW_PRIMARY" -At
   done
   ```

   If a standby's connection names its primary another way, such as by
   `hostaddr` or through a name that moves with the primary, change that
   instead. A standby that has received WAL the new primary lacks cannot
   follow it; step 5's choice means none should. If one does, it never
   reaches `streaming` in step 7, and its log says that the new timeline
   forked off before its current recovery point: rebuild it from the new
   primary as step 4 describes.

7. Check that the standbys stream to the new primary and that a commit
   completes. The probe creates a temporary table, which writes WAL, so its
   commit waits for a synchronous standby like any other; `timeout` bounds
   the wait. It asks for `remote_apply`, the level the replay adapter in
   `tatarus-postgres-replay` uses, so it completes only once a synchronous
   standby has applied the commit, and it records the time it completed.

   ```bash
   psql "host=$DB_HOSTS dbname=$DB_NAME target_session_attrs=read-write connect_timeout=5" \
     -Atc 'SELECT application_name, state, sync_state FROM pg_stat_replication ORDER BY 1'
   timeout 10 psql "host=$DB_HOSTS dbname=$DB_NAME target_session_attrs=read-write connect_timeout=5 options='-c synchronous_commit=remote_apply'" \
     -Atc 'CREATE TEMP TABLE failover_probe AS SELECT now() AS at' \
     && date -u +%Y-%m-%dT%H:%M:%SZ >> "$EVIDENCE_DIR/writes-completed-at"
   psql "host=$DB_HOSTS dbname=$DB_NAME target_session_attrs=read-write connect_timeout=5" \
     -Atc "SELECT pid, now() - xact_start FROM pg_stat_activity WHERE wait_event = 'SyncRep'"
   ```

   The probe prints `SELECT 1`. A session waiting in `SyncRep` has committed
   on the new primary and waits for a standby to confirm it; it finishes on
   its own once a synchronous standby streams, and a probe stopped by
   `timeout` leaves one such session behind. Do not end these sessions:
   ending one tells its client the commit failed while the data stays, on
   no standby. If they keep waiting while standbys stream, the names in
   `SYNC_STANDBYS` do not match the standbys' `application_name`: correct
   the setting as in step 5.

8. Not yet available: counting live trees as tainted while the primary is
   failed over, which gateways do on their own in the specification
   ([When a dependency is down](../spec/architecture.md#when-a-dependency-is-down)).
   No gateway runs yet. Instead, record this as open in the incident record
   so that the drill checks it once gateways exist.

9. Manual: if the database was restored from a backup rather than failed
   over, apply every revocation entry recorded after the backup was taken
   before any high-impact call or new delegation is served
   ([When parts are missing](../spec/architecture.md#when-parts-are-missing)).
   Today the authority's journal is a file apart from PostgreSQL, so a
   restore does not roll back kills; check that this still holds for your
   deployment.

## Exit check

Only the new primary accepts writes, a commit completes on it once a
synchronous standby has applied it, and no session waits in `SyncRep`:

```bash
for HOST in ${DB_HOSTS//,/ }; do
  psql "host=$HOST dbname=$DB_NAME connect_timeout=5" -Atc "SELECT '$HOST', pg_is_in_recovery()" || echo "$HOST|no answer"
done | tee "$EVIDENCE_DIR/members-at-exit.txt"
[ "$(grep -c '|f$' "$EVIDENCE_DIR/members-at-exit.txt")" = 1 ] && grep -qxF "$NEW_PRIMARY|f" "$EVIDENCE_DIR/members-at-exit.txt" \
  && echo "one primary: $NEW_PRIMARY" || echo "NOT ONE PRIMARY"
timeout 10 psql "host=$DB_HOSTS dbname=$DB_NAME target_session_attrs=read-write connect_timeout=5 options='-c synchronous_commit=remote_apply'" \
  -Atc 'CREATE TEMP TABLE failover_probe AS SELECT now() AS at' \
  && date -u +%Y-%m-%dT%H:%M:%SZ >> "$EVIDENCE_DIR/writes-completed-at"
psql "host=$DB_HOSTS dbname=$DB_NAME target_session_attrs=read-write connect_timeout=5" \
  -Atc "SELECT application_name FROM pg_stat_replication WHERE state = 'streaming' AND sync_state IN ('sync', 'quorum') ORDER BY 1"
psql "host=$DB_HOSTS dbname=$DB_NAME target_session_attrs=read-write connect_timeout=5" \
  -Atc "SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'SyncRep'"
```

The loop prints `f` for the new primary only: every other member prints
`t`, or `no answer` while it stays fenced, and the line after it prints
`one primary:` and the new primary's name. A second `f` is a second
primary; fence it at once (step 4). A member you cannot reach may still
answer clients, so its fence is the one step 4 confirmed, not this check.
The probe prints `SELECT 1`. The next
command names at least one synchronous standby: with none, the new primary
acknowledges commits without a standby, and the probe proves nothing. The
last prints `0`. Record the time from `$EVIDENCE_DIR/primary-lost-at` to
the first line of `$EVIDENCE_DIR/writes-completed-at`.

## Drill record

Unconfirmed: no drill has run. The fault-injection drill, one per dependency
and every release ([Drills](../deployment.md#drills)), covers the primary's
row of the dependency table; no fault-injection test exists yet, and the
rehearsal in `tatarus-postgres-replay` runs on one machine. Record each run
below (`OPS-046`); a miss changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Writable after | Data lost | Target met | Record |
|---|---|---|---|---|---|---|
