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
   lost cluster does not reach this one. `CLUSTER`, `AUTHORITY_DIR` and
   `AUTHORITY_KEY` stay those of the surviving cluster.

   Each line re-issued becomes a kill that nothing lifts, so take the records
   from a copy of the lost cluster's journal if one can be read, and verify it
   first. `repair-journal` checks every record's signature and chain against
   the lost authority's pinned public key, and refuses a copy that does not
   hold a revocation head retained from that cluster: the
   `revocation-head.json` of an earlier incident, or a checkpoint stored away
   from its host. It also removes an incomplete final line, so it runs on a
   copy, never on the only one. Each attempt copies into a new directory, so
   trying another copy cannot overwrite one already verified.

   ```bash
   unset RETAINED_KILLS
   export LOST_CLUSTER=cluster-b                                  # the lost cluster
   export LOST_JOURNAL=/path/to/lost-journal.jsonl                # a copy of its journal
   export LOST_AUTHORITY_KEY=/path/to/lost-revocation.pub         # its authority's pinned public key
   export LOST_CHECKPOINT=/path/to/lost-revocation-head.json      # a revocation head retained from it
   ATTEMPT=$(mktemp -d "$EVIDENCE_DIR/lost-journal.XXXXXX")
   install -m 0600 "$LOST_JOURNAL" "$ATTEMPT/journal.jsonl"
   install -m 0600 "$LOST_AUTHORITY_KEY" "$ATTEMPT/revocation.pub"
   install -m 0600 "$LOST_CHECKPOINT" "$ATTEMPT/revocation-head.json"
   tatarusctl repair-journal --journal "$ATTEMPT/journal.jsonl" --cluster "$LOST_CLUSTER" \
     --key "$ATTEMPT/revocation.pub" --checkpoint "$ATTEMPT/revocation-head.json" \
     > "$ATTEMPT/verified.json" \
     && export RETAINED_KILLS="$ATTEMPT/journal.jsonl"
   ```

   A refusal means nothing in that copy is used. "record hash mismatch" or
   "signature verification failed" means the copy was altered or came from
   another authority; "journal does not include the retained revocation
   checkpoint" means it is older than the retained head and lacks later
   kills. Find a better copy and run the block again, or fall back to the
   incident records below.

   If no copy of the journal can be verified, the `kills.jsonl` files of
   earlier incidents are what remains. Not yet available: verifying the
   signature of a single retained record. Treat those records as unverified:
   the review below keeps only a line that the earlier incident's own record
   accounts for. The line below sets nothing once a journal copy has been
   verified. If the block above has not run, also set `LOST_CLUSTER`.

   ```bash
   [ -n "${RETAINED_KILLS:-}" ] || export RETAINED_KILLS=/path/to/retained-kills.jsonl   # only when no journal copy was verified
   ```

   Sort the records. The lost cluster's persistent kills go to `reissue.tsv`,
   with the `_` a record spells in a kind turned into the `-` the command
   line takes. Every other record goes to `not-reissued.tsv`, under the
   reason it is left out:

   - `transaction`: the lost cluster's trees end anyway.
   - `session-cutoff`: the record ends the sessions a user started before a
     time, not the user. `tatarusctl kill` cannot write a cutoff, and as a
     plain user kill it would stop that user for good.
   - `other-record`: not a kill of the lost cluster. Only the unverified
     fallback can hold one.

   ```bash
   rm -f "$EVIDENCE_DIR/retained.tsv" "$EVIDENCE_DIR/reissue.tsv" "$EVIDENCE_DIR/not-reissued.tsv"
   jq -r -s --arg cluster "${LOST_CLUSTER:?set LOST_CLUSTER to the lost cluster}" '.[] | (if .body.domain != "nexus-tatarusgate/revocation-entry/v1" or .body.stream != $cluster then "other-record" elif .body.payload.selector.kind == "transaction" then "transaction" elif .body.payload.session_cutoff_unix_ms != null then "session-cutoff" else "reissue" end) as $why | .body.payload | [$why, .selector.tenant, ((.selector.kind // "") | gsub("_"; "-")), .selector.value, .reason_code, .session_cutoff_unix_ms] | @tsv' \
     "${RETAINED_KILLS:?no verified journal copy and no accounted-for kills file}" > "$EVIDENCE_DIR/retained.tsv" \
     && awk -F '\t' '$1 == "reissue"' "$EVIDENCE_DIR/retained.tsv" | cut -f 2-5 | sort -u > "$EVIDENCE_DIR/reissue.tsv" \
     && awk -F '\t' '$1 != "reissue"' "$EVIDENCE_DIR/retained.tsv" > "$EVIDENCE_DIR/not-reissued.tsv" \
     && wc -l "$EVIDENCE_DIR/retained.tsv" "$EVIDENCE_DIR/reissue.tsv" "$EVIDENCE_DIR/not-reissued.tsv"
   ```

   Manual: the incident commander reviews both lists before going on, since
   a kill wider than one namespace needs that role
   ([Who may kill](../spec/architecture.md#who-may-kill)). Remove from
   `reissue.tsv` any line you cannot account for, and record why. Not yet
   available: re-issuing a session cutoff. Instead, for each
   `session-cutoff` line, end that user's sessions at the identity provider
   by its own procedure, and record the time.

   Check that the kills fit. A journal holds at most 10,000 entries and frees
   none, and once it is full every later kill in that cluster is refused, the
   operator's too ([known limit I8](../kernel/known-limits.md)). This runbook
   leaves at least 2,000 entries free, the size of the operator reserve, so
   the line below must print at least 2000:

   ```bash
   tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" > "$EVIDENCE_DIR/revocation-head-before.json" \
     && echo "free after the re-issue: $(( 10000 - $(jq '.sequence' "$EVIDENCE_DIR/revocation-head-before.json") - $(grep -c '' "$EVIDENCE_DIR/reissue.tsv") ))"
   ```

   `journal has no revocation entries` means none are in use, so 10,000 less
   the lines of `reissue.tsv` stay free. A line whose selector this cluster
   already holds a kill for takes no entry, so the number printed is a
   floor. If it is
   below 2,000, the incident commander chooses the lines to keep and records
   the rest as not re-issued: a tenant kill already covers every other line
   of its tenant.

   Then re-issue them. A kill that fails prints its error and the line it
   came from, and the loop goes on to the next line; the exit check lists
   every line left without a record. A refused kill prints only `authority
   did not acknowledge a commit`: the authority writes its reason, such as
   `revocation journal capacity exhausted`, to its own log. Running the loop
   again is safe: a selector this cluster already holds a kill for returns
   that record and takes no new entry. Only a user who holds just a session
   cutoff here gains one new record, the lasting kill. Each new record is an
   operator kill owned by `$OPERATOR`, whoever wrote the original; the
   verified copy keeps the original.

   ```bash
   while IFS=$'\t' read -r TENANT KIND VALUE REASON || [ -n "$TENANT" ]; do
     tatarusctl kill --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
       --tenant "$TENANT" --kind "$KIND" --value "$VALUE" \
       --owner "$OPERATOR" --reason-code "$REASON" \
       >> "$EVIDENCE_DIR/kills.jsonl" \
       || printf 'not re-issued: %s\t%s\t%s\t%s\n' "$TENANT" "$KIND" "$VALUE" "$REASON" >&2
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
- Every line of `reissue.tsv` has a signed kill record from the surviving
  cluster, and the journal holds the last of them in its place. The `comm`
  line prints each line left without a record, so it must print nothing.
  `revocation-checkpoint --checkpoint` replays the journal and refuses unless
  the record at the last kill's sequence is that kill: `replay has not
  reached the retained revocation checkpoint` means the journal is shorter,
  and `entry differs from the retained revocation checkpoint` means it holds
  another record there. The records form a signed hash chain, so the earlier
  kills hold their places too, unless the authority's signing key was
  stolen.

  ```bash
  jq -r --arg cluster "$CLUSTER" 'select(.body.stream == $cluster) | .body.payload.selector | [.tenant, (.kind | gsub("_"; "-")), .value] | @tsv' "$EVIDENCE_DIR/kills.jsonl" | sort -u > "$EVIDENCE_DIR/reissued.tsv"
  cut -f 1-3 "$EVIDENCE_DIR/reissue.tsv" | sort -u | comm -23 - "$EVIDENCE_DIR/reissued.tsv"
  jq -c -s --arg cluster "$CLUSTER" 'map(select(.body.stream == $cluster)) | max_by(.body.sequence) | {sequence: .body.sequence, hash}' "$EVIDENCE_DIR/kills.jsonl" > "$EVIDENCE_DIR/last-kill.json"
  tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
    --freshness-key "$FRESHNESS_KEY" --checkpoint "$EVIDENCE_DIR/last-kill.json"
  ```

## Drill record

Unconfirmed: no drill has run. The regional failover drill, twice a year
([Drills](../deployment.md#drills)), proves the recovery objectives. Record
each run below (`OPS-046`); a miss changes the steps or the target
(`OPS-047`).

| Date | Where | Run by | Traffic moved after | Stores restored after | Targets met | Record |
|---|---|---|---|---|---|---|
