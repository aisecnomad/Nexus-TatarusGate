# Regional failover

> **Today:** this is a Phase 4 procedure, and almost none of it is built: no
> global load balancing, no cross-region restore and no global revocation tier
> ([Read this first](README.md#read-this-first)). Without the global tier a
> kill lives only in the journal of the cluster that took it, so step 3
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

Both clocks start when the incident commander declares the region lost, so
here `PAGED_AT` is the time of the declaration, not of a page. The
specification does not say when the 30 minutes start (`OPS-Q13`); this
runbook uses the declaration.

## What stops while it runs

The lost cluster's trees and pending approvals. Tenants pinned to that region wait

Live trees of the lost cluster end: their tokens cannot be renewed, and
users start new trees in another cluster. Pending approvals there are void.
Calls in flight have an unknown outcome until resolved from receipts.

## Steps

1. Record the declaration, which `PAGED_AT` holds in this runbook.

   ```bash
   echo "${PAGED_AT:?set PAGED_AT to the time the region was declared lost}" > "$EVIDENCE_DIR/declared-at"
   ```

2. Manual: list the lost region's tenants and decide, for each, from the
   processing-domain matrix, whether it may move. A tenant whose data may be
   processed only in the lost region waits for that region. The matrix
   decides, never the load balancer. Record the decision per tenant.

3. Re-issue, in the surviving cluster, the kills that must still hold there.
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
   another authority. "journal does not include the retained revocation
   checkpoint" means no record of the copy matches the head: the copy is
   older than the head, or the head comes from another journal, such as
   another cluster's, so check where the head came from before you discard
   the copy. Find a better copy and run the block again, or fall back to the
   incident records below.

   A verified copy holds the lost cluster's kills up to the head in its
   `verified.json`, and none after it: a kill the lost authority took after
   the copy was made is missing. When several copies verify, use the one
   with the highest head. The review below also lists the records of the
   lost cluster above that head that earlier incidents kept.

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
   reason it is left out. `retained.tsv` keeps every record with its owner,
   origin and sequence, for the review below:

   - `transaction`: the lost cluster's trees end anyway.
   - `session-cutoff`: the record ends the sessions a user started before a
     time, not the user. `tatarusctl kill` cannot write a cutoff, and as a
     plain user kill it would stop that user for good.
   - `other-record`: not a kill of the lost cluster. Only the unverified
     fallback can hold one.

   ```bash
   rm -f "$EVIDENCE_DIR/retained.tsv" "$EVIDENCE_DIR/reissue.tsv" "$EVIDENCE_DIR/not-reissued.tsv"
   jq -r -s --arg cluster "${LOST_CLUSTER:?set LOST_CLUSTER to the lost cluster}" '.[] | (if .body.domain != "nexus-tatarusgate/revocation-entry/v1" or .body.stream != $cluster then "other-record" elif .body.payload.selector.kind == "transaction" then "transaction" elif .body.payload.session_cutoff_unix_ms != null then "session-cutoff" else "reissue" end) as $why | .body.sequence as $seq | .body.payload | [$why, .selector.tenant, ((.selector.kind // "") | gsub("_"; "-")), .selector.value, .reason_code, .session_cutoff_unix_ms, .owner, (.origin // "operator"), $seq] | @tsv' \
     "${RETAINED_KILLS:?no verified journal copy and no accounted-for kills file}" > "$EVIDENCE_DIR/retained.tsv" \
     && awk -F '\t' '$1 == "reissue"' "$EVIDENCE_DIR/retained.tsv" | cut -f 2-5 | sort -u > "$EVIDENCE_DIR/reissue.tsv" \
     && awk -F '\t' '$1 != "reissue"' "$EVIDENCE_DIR/retained.tsv" > "$EVIDENCE_DIR/not-reissued.tsv" \
     && wc -l "$EVIDENCE_DIR/retained.tsv" "$EVIDENCE_DIR/reissue.tsv" "$EVIDENCE_DIR/not-reissued.tsv"
   ```

   On the verified path, list the lost cluster's records that earlier
   incidents kept from after the copy's head. `EARLIER_INCIDENTS` is a
   directory holding a copy of each earlier incident's evidence directory.
   Each line of `after-copy.tsv` gives a record's sequence, the same reason
   column as `retained.tsv`, then its tenant, kind, value and reason code.
   The block prints `NOT LISTED` and writes no list when the copy was not
   verified or no `kills.jsonl` is found; when no earlier incident kept one,
   there is nothing to add, so record that. `awk 1` ends each file's last
   line, so a file cut off mid-line cannot join the first record of the
   next. The block's last line prints each line of those files that is not
   a whole record: such a line was not read, so check it by hand.

   ```bash
   export EARLIER_INCIDENTS=/path/to/earlier-incidents   # a copy of each earlier incident's evidence directory
   rm -f "${EVIDENCE_DIR:?}/after-copy.tsv"
   EARLIER=("${EARLIER_INCIDENTS:?}"/*/kills.jsonl)
   HEAD_SEQ=$(jq -e '.head.sequence' "$(dirname "${RETAINED_KILLS:?}")/verified.json") && [ -f "${EARLIER[0]}" ] \
     && awk 1 "${EARLIER[@]}" > "$EVIDENCE_DIR/after-copy.lines" \
     && jq -R -r --arg cluster "${LOST_CLUSTER:?}" --argjson head "$HEAD_SEQ" 'fromjson? | select(.body.domain == "nexus-tatarusgate/revocation-entry/v1" and .body.stream == $cluster and .body.sequence > $head) | (if .body.payload.selector.kind == "transaction" then "transaction" elif .body.payload.session_cutoff_unix_ms != null then "session-cutoff" else "reissue" end) as $why | [.body.sequence, $why, .body.payload.selector.tenant, (.body.payload.selector.kind | gsub("_"; "-")), .body.payload.selector.value, .body.payload.reason_code] | @tsv' \
       "$EVIDENCE_DIR/after-copy.lines" > "$EVIDENCE_DIR/after-copy.raw" \
     && sort -u "$EVIDENCE_DIR/after-copy.raw" > "$EVIDENCE_DIR/after-copy.tsv"
   wc -l "$EVIDENCE_DIR/after-copy.tsv" || echo "NOT LISTED: no verified copy, or no kills.jsonl under $EARLIER_INCIDENTS"
   grep -H -n -v -x '{.*}' "${EARLIER[@]}"
   ```

   Manual: the incident commander reviews these lists before going on,
   since a kill wider than one namespace needs that role
   ([Who may kill](../spec/architecture.md#who-may-kill)). Remove from
   `reissue.tsv` any line you cannot account for, and record why. A record
   whose origin is `automated` came from an identity-provider event or
   another automatic source, not from a person: re-issued, it becomes an
   operator kill, so check it against its source first. A line of
   `after-copy.tsv` is unverified. For a `reissue` line, add its last four
   columns, tab-separated, to `reissue.tsv` only if its incident's record
   accounts for it; leave a `transaction` line out, and treat a
   `session-cutoff` line as the next sentences say. Not yet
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
   while IFS=$'\t' read -r TENANT KIND VALUE REASON <&3 || [ -n "$TENANT" ]; do
     tatarusctl kill --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
       --tenant="$TENANT" --kind "$KIND" --value="$VALUE" \
       --owner="$OPERATOR" --reason-code="$REASON" \
       >> "$EVIDENCE_DIR/kills.jsonl" \
       || printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%H:%M:%SZ)" "$TENANT" "$KIND" "$VALUE" "$REASON" | tee -a "$EVIDENCE_DIR/kills-failed.tsv" >&2
   done 3< "$EVIDENCE_DIR/reissue.tsv"
   ```

   `kills-failed.tsv` keeps each failed attempt with its time, as a record:
   a line in it that a later run re-issued has a record in `kills.jsonl`,
   which the exit check reads.

   Manual: no gateway or Token Service refuses a request because of a kill
   yet ([Read this first](README.md#read-this-first)). For each line
   re-issued, also stop what it names in this cluster, and record the move:
   for a workload, agent, tool or backend, one of the moves that section
   lists; for a user, disable the account at the identity provider; for a
   tenant, a deny network policy on its namespaces.

4. Not yet available: moving traffic through TatarusGate. Instead, change the
   global load balancer or DNS for the tenants allowed to move, by its own
   procedure, and record the time. Move a tenant only once step 3 has
   re-issued its lines of `reissue.tsv` here, or recorded them as not
   re-issued: until then a user, workload or agent killed in the lost
   cluster is not killed here. A tenant with no line can move at once.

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
   copy away from its authority's host. The journal must still hold the
   cluster's last retained head, so a journal that lost kills it held before
   cannot pass.

   ```bash
   tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
     --checkpoint "$REVOCATION_CHECKPOINT" > "$EVIDENCE_DIR/revocation-head.json"
   ```

9. Manual: before the lost region takes traffic again, check each of its
   journals against its last retained head, then re-issue there every kill
   the surviving clusters took from `declared-at` on, by step 3's
   procedure with the surviving cluster as the source. Until then a user or
   workload killed during the outage is not killed there.

## Exit check

- The tenants allowed to move are served from another region, within 15
  minutes of the declaration.
- Every restored store accepts writes, within 30 minutes of the declaration.
- Each re-issued line has its stopping move recorded (step 3).
- Every line of `reissue.tsv` has a signed kill record from the surviving
  cluster, and the journal holds the last of them in its place. The `comm`
  line prints each line left without a record, so it must print nothing.
  `revocation-checkpoint --checkpoint` replays the journal and refuses unless
  the record at the last kill's sequence is that kill: `replay has not
  reached the retained revocation checkpoint` means the journal is shorter,
  and `entry differs from the retained revocation checkpoint` means it holds
  another record there. The records form a signed hash chain, so the earlier
  kills hold their places too, unless the authority's signing key was
  stolen. When `reissue.tsv` is empty, nothing needed re-issuing and there
  is no kill to pin: the block says so instead, and that is recorded.

  ```bash
  jq -r --arg cluster "$CLUSTER" 'select(.body.stream == $cluster) | .body.payload.selector | [.tenant, (.kind | gsub("_"; "-")), .value] | @tsv' "$EVIDENCE_DIR/kills.jsonl" | sort -u > "$EVIDENCE_DIR/reissued.tsv"
  cut -f 1-3 "$EVIDENCE_DIR/reissue.tsv" | sort -u | comm -23 - "$EVIDENCE_DIR/reissued.tsv"
  if [ -s "$EVIDENCE_DIR/reissued.tsv" ]; then
    jq -c -s --arg cluster "$CLUSTER" 'map(select(.body.stream == $cluster)) | max_by(.body.sequence) | {sequence: .body.sequence, hash}' "$EVIDENCE_DIR/kills.jsonl" > "$EVIDENCE_DIR/last-kill.json"
    tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
      --freshness-key "$FRESHNESS_KEY" --checkpoint "$EVIDENCE_DIR/last-kill.json"
  else
    echo "no kill record of this cluster: right only if reissue.tsv is empty"
  fi
  ```

## Drill record

Unconfirmed: no drill has run. The regional failover drill, twice a year
([Drills](../deployment.md#drills)), proves the recovery objectives. Record
each run below (`OPS-046`); a miss changes the steps or the target
(`OPS-047`).

| Date | Where | Run by | Traffic moved after | Stores restored after | Targets met | Record |
|---|---|---|---|---|---|---|
