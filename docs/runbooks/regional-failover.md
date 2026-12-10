# Regional failover

> **Today:** this is a Phase 4 procedure, and almost none of it is built: no
> global load balancing, no cross-region restore and no global revocation tier
> ([Read this first](README.md#read-this-first)). Without the global tier a
> kill lives only in the journal of the cluster that took it, so step 4
> re-issues in the surviving cluster the kills that must still hold.

## Trigger

Loss of a region

A decision by the incident commander, not an alert: the region's clusters
cannot be reached, or cannot be trusted, and will not return within the
target.

## Owner

Incident commander

The incident commander cannot be the second signer on their own action.

## Target

Traffic moved within 15 minutes. Stores restored within 30 minutes

Both clocks start when the incident commander declares the region lost. The
specification does not say when the 30 minutes start (`OPS-Q13`); this
runbook uses the declaration.

## What stops while it runs

The lost cluster's trees and pending approvals. Tenants pinned to that region wait

Live trees of the lost cluster end: their tokens cannot be renewed, and
users start new trees in another cluster. Pending approvals there are void.
Calls in flight have an unknown outcome until resolved from receipts.

## Steps

1. Record the declaration.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/declared-at"
   ```

2. Manual: list the lost region's tenants and decide, for each, from the
   processing-domain matrix, whether it may move. A tenant whose data may be
   processed only in the lost region waits for that region. The matrix
   decides, never the load balancer. Record the decision per tenant.

3. Not yet available: moving traffic through TatarusGate. Instead, change the
   global load balancer or DNS for the tenants allowed to move, by its own
   procedure, and record the time.

4. Re-issue, in the surviving cluster, the kills that must still hold there.
   Each cluster's authority holds only its own list, so a kill issued in the
   lost cluster does not reach this one. Transaction kills are left out: the
   lost cluster's trees end anyway. `CLUSTER`, `AUTHORITY_DIR` and
   `AUTHORITY_KEY` stay those of the surviving cluster.

   Each line re-issued becomes a kill that nothing lifts, so take the records
   from a copy of the lost cluster's journal if one can be read, and verify it
   first. `repair-journal` checks every record's signature and chain against
   the lost authority's pinned public key, and refuses a copy that does not
   hold a revocation head retained from that cluster: the
   `revocation-head.json` of an earlier incident, or a checkpoint stored away
   from its host. It also removes an incomplete final line, so it runs on a
   copy, never on the only one.

   ```bash
   unset RETAINED_KILLS
   export LOST_CLUSTER=cluster-b                                  # the lost cluster
   export LOST_JOURNAL=/path/to/lost-journal.jsonl                # a copy of its journal
   export LOST_AUTHORITY_KEY=/path/to/lost-revocation.pub         # its authority's pinned public key
   export LOST_CHECKPOINT=/path/to/lost-revocation-head.json      # a revocation head retained from it
   install -m 0600 "$LOST_JOURNAL" "$EVIDENCE_DIR/lost-journal.jsonl"
   install -m 0600 "$LOST_AUTHORITY_KEY" "$EVIDENCE_DIR/lost-revocation.pub"
   install -m 0600 "$LOST_CHECKPOINT" "$EVIDENCE_DIR/lost-revocation-head.json"
   tatarusctl repair-journal --journal "$EVIDENCE_DIR/lost-journal.jsonl" --cluster "$LOST_CLUSTER" \
     --key "$EVIDENCE_DIR/lost-revocation.pub" --checkpoint "$EVIDENCE_DIR/lost-revocation-head.json" \
     > "$EVIDENCE_DIR/lost-journal-verified.json" \
     && export RETAINED_KILLS="$EVIDENCE_DIR/lost-journal.jsonl"
   ```

   A refusal means nothing in that copy is used. "record hash mismatch" or
   "signature verification failed" means the copy was altered or came from
   another authority; "journal does not include the retained revocation
   checkpoint" means it is older than the retained head and lacks later
   kills. Find a better copy, or fall back to the incident records below.

   If no copy of the journal can be verified, the `kills.jsonl` files of
   earlier incidents are what remains. Not yet available: verifying the
   signature of a single retained record. Treat those records as unverified:
   the review below keeps only a line that the earlier incident's own record
   accounts for.

   ```bash
   export RETAINED_KILLS=/path/to/retained-kills.jsonl   # only when no journal copy was verified
   ```

   List the kills to re-issue. The filter reads only kill records, and turns
   the `_` a record spells in a kind into the `-` the command line takes.

   ```bash
   jq -r 'select(.body.domain == "nexus-tatarusgate/revocation-entry/v1" and .body.payload.selector.kind != "transaction") | .body.payload | [.selector.tenant, (.selector.kind | gsub("_"; "-")), .selector.value, .reason_code] | @tsv' \
     "${RETAINED_KILLS:?no verified journal copy and no accounted-for kills file}" | sort -u > "$EVIDENCE_DIR/reissue.tsv"
   ```

   Manual: the incident commander reviews `reissue.tsv` before going on,
   since a kill wider than one namespace needs that role
   ([Who may kill](../spec/architecture.md#who-may-kill)). Remove any line
   you cannot account for. Then run the loop once: a kill that already holds
   is accepted again and appends a second record, and the journal holds at
   most 10,000 entries.

   ```bash
   while IFS=$'\t' read -r TENANT KIND VALUE REASON; do
     tatarusctl kill --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
       --tenant "$TENANT" --kind "$KIND" --value "$VALUE" \
       --owner "$OPERATOR" --reason-code "$REASON" \
       >> "$EVIDENCE_DIR/kills.jsonl"
   done < "$EVIDENCE_DIR/reissue.tsv"
   ```

5. Not yet available: restoring the lost region's stores in another region:
   PostgreSQL from its asynchronous replica and point-in-time backups (up to 5
   minutes of data can be lost), the Token Vault, and the Registry, policy
   and configuration re-applied from the source repository. Instead, restore
   each by the database's and the platform's own procedures, and record the
   time each store accepts writes.

6. Not yet available: rebuilding the running totals of cumulative limits from
   receipts before any high-impact call under such a limit is served
   (`tatarus-token` does not build them yet). Instead, keep high-impact routes
   that have a cumulative limit closed in the surviving cluster until the
   totals are rebuilt.

7. Manual: tell requesters that pending approvals of the lost cluster are
   void and calls must be requested again, and that calls in flight are
   resolved from receipts. A call with an idempotency key can be retried
   safely.

8. Save the verified revocation head of the surviving cluster, and store a
   copy away from its authority's host.

   ```bash
   tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" > "$EVIDENCE_DIR/revocation-head.json"
   ```

## Exit check

- The tenants allowed to move are served from another region, within 15
  minutes of the declaration.
- Every restored store accepts writes, within 30 minutes of the declaration.
- Every re-issued kill is in the surviving cluster's journal: the verified
  head's sequence is at least the last kill's.

  ```bash
  echo "last kill: $(jq -s 'map(.body.sequence) | max' "$EVIDENCE_DIR/kills.jsonl") verified head: $(jq '.sequence' "$EVIDENCE_DIR/revocation-head.json")"
  ```

## Drill record

Unconfirmed: no drill has run. The regional failover drill, twice a year
([Drills](../deployment.md#drills)), proves the recovery objectives. Record
each run below (`OPS-046`); a miss changes the steps or the target
(`OPS-047`).

| Date | Where | Run by | Traffic moved after | Stores restored after | Targets met | Record |
|---|---|---|---|---|---|---|
