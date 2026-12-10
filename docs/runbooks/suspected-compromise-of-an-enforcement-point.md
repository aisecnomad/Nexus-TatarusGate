# Suspected compromise of an enforcement point

> **Today:** no enforcement point or Token Service reads the kill list, and no
> command revokes a node's audit key or re-signs a tree yet
> ([Read this first](README.md#read-this-first)). The isolation in step 3 is
> what stops the node, once its checks show that it holds. The kills record
> the decision so that enforcement applies it once it reads the list.

## Trigger

An integrity alert, a reconciliation mismatch, or an abnormal pattern of exchanges from one node

Any one of the three is enough to start; do not wait for a second signal,
because the containment target is counted from the page. None of the three
pages anyone yet: the checkpoint-lag alert and the reconciliation findings
exist only as library functions (`AuditLedger::evaluate_checkpoint_lag` and
`reconcile_ledger_and_wal` in `tatarus-audit-ledger`), and no threshold for an
abnormal pattern is defined (`OPS-Q9`). Start this runbook by hand when any of
them is reported.

## Owner

Platform security on-call

The owner cannot be a policy author for the same change. Stopping one node is
this runbook's own step. Stopping the gateway as a whole is a break-glass
action: two platform administrators, a stated reason, and security paged. A
kill entry cannot stop a gateway, because the kill depends on it
([Who may kill](../spec/architecture.md#who-may-kill)).

## Target

Contained in 5 minutes: the node's SVID and audit key are revoked and the node is drained. State re-signed in 15 minutes per tenant

Both clocks start at the page. Two parts of the target have no command yet:
revoking the audit key (step 8) and re-signing (step 9). Until they do, this
runbook can contain the node but cannot meet the whole target.

## What stops while it runs

Trees the node served count as tainted until re-signed. Trees it could renew in the last 15 minutes are killed

Taking the pod out of its Service sends new connections to the other nodes.
A stream the pod already carries ends when the isolation cuts it, which
depends on the network plugin, or when the pod is removed. The restrictive records the node wrote, such as taint flags
and consumed budget, are kept: a stolen node key can over-restrict a tree but
never clear one. Other nodes keep serving.

## Steps

1. Set the variables for this incident, on top of those in
   [Before you run a command](README.md#before-you-run-a-command). Take the
   node's name and receipt public key from your own record of enrolled node
   keys, never from the node: a compromised node can report any key it likes.

   ```bash
   export NODE_POD=gateway-7d9f8-abcde                  # the suspect enforcement point's pod
   export NODE_NAMESPACE=tatarusgate-system             # the namespace it runs in
   export NODE_ID=gateway-7d9f8-abcde                   # the node name its receipts are signed under
   export NODE_RECEIPT_KEY=/etc/tatarus/nodes/gateway-7d9f8-abcde.pub   # its enrolled receipt key
   export STARTED_MS=$(( $(date -u +%s) * 1000 ))       # the page's time if you have it, else now
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Record the pod and the host it runs on before anything changes. The logs
   are the node's own account and may lie; they are kept as evidence, not
   trusted.

   ```bash
   kubectl get pod "$NODE_POD" --namespace "$NODE_NAMESPACE" --output json > "$EVIDENCE_DIR/node-pod.json"
   kubectl logs "$NODE_POD" --namespace "$NODE_NAMESPACE" --all-containers --timestamps > "$EVIDENCE_DIR/node-logs.txt"
   export NODE_POD_UID=$(jq -r '.metadata.uid' "$EVIDENCE_DIR/node-pod.json")
   export NODE_POD_IP=$(jq -r '.status.podIP' "$EVIDENCE_DIR/node-pod.json")
   export K8S_NODE=$(jq -r '.spec.nodeName' "$EVIDENCE_DIR/node-pod.json")
   ```

3. Isolate the node. Network policies only add allowed traffic: a policy
   with no rules isolates a pod only from what no other policy that selects
   the pod allows, and a gateway's own policies allow its clients and
   backends. So the pod gives up every label, as recorded in step 2, and
   keeps only `tatarusgate.io/isolated=true`. That takes it out of every
   Service, out of every policy that selects it by label, and out of its
   Deployment, which starts a replacement. The host is cordoned first, so the
   replacement lands on another one. The pod itself keeps running, so it can
   still be examined; `kubectl` reaches it through the API server, which no
   policy blocks.

   ```bash
   kubectl cordon "$K8S_NODE"
   kubectl get networkpolicies,services,endpointslices --namespace "$NODE_NAMESPACE" --output yaml > "$EVIDENCE_DIR/network-before.yaml"
   echo '{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"tatarusgate-isolate-suspect-node"},"spec":{"podSelector":{"matchLabels":{"tatarusgate.io/isolated":"true"}},"policyTypes":["Ingress","Egress"]}}' \
     | kubectl apply --namespace "$NODE_NAMESPACE" -f -
   kubectl label pod "$NODE_POD" --namespace "$NODE_NAMESPACE" --overwrite \
     $(jq -r '.metadata.labels // {} | keys[] | select(. != "tatarusgate.io/isolated") | . + "-"' "$EVIDENCE_DIR/node-pod.json") \
     tatarusgate.io/isolated=true
   ```

   Then check that the isolation holds. The first command lists every
   EndpointSlice that still routes to the pod. The second lists every policy
   in the namespace that still selects the pod and allows it something, such
   as one that selects every pod. Both must print nothing. Neither sees a
   policy of the network plugin itself, or one that applies to the whole
   cluster: check those by the plugin's own means.

   ```bash
   kubectl get endpointslices --all-namespaces --output json | jq -r --arg uid "$NODE_POD_UID" --arg ip "$NODE_POD_IP" '.items[] | select(any(.endpoints[]?; .targetRef.uid? == $uid or any(.addresses[]?; . == $ip))) | "\(.metadata.namespace)/\(.metadata.name)"'
   kubectl get networkpolicies --namespace "$NODE_NAMESPACE" --output json | jq -r --argjson labels '{"tatarusgate.io/isolated":"true"}' '.items[] | select(.spec.podSelector as $s | (($s.matchLabels // {}) | to_entries | all(.key as $k | $labels[$k] == .value)) and (($s.matchExpressions // []) | all(.key as $k | if .operator == "In" then any(.values[]; . == $labels[$k]) elif .operator == "NotIn" then all(.values[]; . != $labels[$k]) elif .operator == "Exists" then $labels | has($k) else ($labels | has($k) | not) end))) | select((.spec.ingress // []) != [] or (.spec.egress // []) != []) | .metadata.name'
   ```

   Manual: confirm it from outside the pod, because a plugin that does not
   enforce network policies accepts them and does nothing. From a pod that
   could reach the gateway before step 3, one of its clients, a TCP
   connection to `$NODE_POD_IP` on the gateway's port must now fail; `kubectl
   debug` with an image that has `nc` is one way. A pod you start in
   `$NODE_NAMESPACE` with only the label `tatarusgate.io/isolated=true` is
   selected by the same policies as the suspect pod: from it, a connection
   to a backend the gateway calls must fail too. Never rely on the suspect
   pod's own report.

   If a check fails or cannot be done within the 5-minute target, the
   isolation has not been shown to hold: copy the spool (step 4), then remove
   the pod (step 11) at once. Do the same unless you know that the network
   plugin cuts connections that were open before step 3. Removing the pod
   loses what is only in its memory; leaving it reachable leaves it serving.

4. Not yet available: a command that fetches a node's receipt spool. Where
   the spool lives depends on how the node is deployed, and no packaged
   deployment exists yet. Instead, copy the file the node writes its receipts
   to off the node, to `$EVIDENCE_DIR/receipts.spool.copy`, before step 11
   removes the pod: a spool on an `emptyDir` volume is deleted with it. Do not
   open the spool on the node with anything that can write to it.

5. Verify the copy against the node's enrolled key, then list the trees the
   node served and those it served in the 15 minutes before the page. The
   copy made by `install` is owned by you and writable by no one else, which
   `tatarusctl` requires. The lists are read line by line, so a damaged line
   cannot hide the lines after it: a line with no readable tree goes to
   `unreadable-lines.txt`, and any tree that can still be read from it to
   `unreadable-txns.txt`.

   ```bash
   install -m 0600 "$EVIDENCE_DIR/receipts.spool.copy" "$EVIDENCE_DIR/receipts.spool"
   tatarusctl receipt-verify --spool "$EVIDENCE_DIR/receipts.spool" --node "$NODE_ID" --key "$NODE_RECEIPT_KEY" > "$EVIDENCE_DIR/receipt-head.json"
   jq -R -r 'fromjson? | (.body.payload.txn)? | strings' "$EVIDENCE_DIR/receipts.spool" | sort -u > "$EVIDENCE_DIR/served-txns.txt"
   jq -R -r --argjson since "$(( STARTED_MS - 15 * 60 * 1000 ))" 'fromjson? | select((.body.payload.time_unix_ms)? >= $since) | (.body.payload.txn)? | strings' "$EVIDENCE_DIR/receipts.spool" | sort -u > "$EVIDENCE_DIR/recent-txns.txt"
   jq -R -r 'select([fromjson? | (.body.payload.txn)? | strings] == [])' "$EVIDENCE_DIR/receipts.spool" > "$EVIDENCE_DIR/unreadable-lines.txt"
   grep -o '"txn":"[A-Za-z0-9._:/-]*"' "$EVIDENCE_DIR/unreadable-lines.txt" | cut -d '"' -f 4 | sort -u > "$EVIDENCE_DIR/unreadable-txns.txt"
   ```

   If `receipt-verify` says `wrong record domain or stream`, the node name is
   wrong. Any other refusal means the chain does not verify: keep both files
   and treat every tree in the spool as served in the last 15 minutes, so
   step 6 takes `served-txns.txt` and `unreadable-txns.txt` rather than
   `recent-txns.txt`. Do the same whenever `unreadable-lines.txt` is not
   empty, and record how many lines it holds. Even a spool that verifies was
   signed with the key the node may have lost, and its times are the node's
   word, so these lists are a lower bound on the trees it could renew
   (`OPS-Q10`).

6. Not yet available: finding the tenant of each tree. Receipts name no
   tenant, a kill needs one, and the tenant of each tree is in the Token
   Service's delegation records, which no command reads yet. Instead, write
   `$EVIDENCE_DIR/kill-list.tsv` with one `tenant<TAB>txn` line for every txn
   in `recent-txns.txt`, or in the lists step 5 named instead, taking each
   tenant from the Token Service's records.

7. Kill the trees the node could renew in the last 15 minutes, on the
   authority's host. Each kill prints its signed record, which is kept.
   Repeating a kill is safe: the authority returns the original record and
   takes no new entry.

   First check that the kills fit. A spool can name up to 100,000 receipts,
   but a journal holds at most 10,000 entries and frees none, and once it is
   full every later kill in that cluster is refused, the operator's too
   ([known limit I8](../kernel/known-limits.md)). This runbook leaves at
   least 2,000 entries free, the size of the operator reserve, so the line
   below must print at least 2000:

   ```bash
   tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" > "$EVIDENCE_DIR/revocation-head-before.json" \
     && echo "free after these kills: $(( 10000 - $(jq '.sequence' "$EVIDENCE_DIR/revocation-head-before.json") - $(grep -c '' "$EVIDENCE_DIR/kill-list.tsv") ))"
   ```

   `journal has no revocation entries` means none are in use, so 10,000 less
   the lines of `kill-list.tsv` stay free. A tree this cluster has already
   killed takes no entry, so the number printed is a floor. If it is below
   2,000, no selector covers only the trees of one node: the incident
   commander chooses the lines to keep and records the rest as not killed.
   Today the isolation in step 3 is what stops the node.

   A kill cannot be lifted, so check the list before any kill is issued. The
   line below prints every line of `kill-list.tsv` that is not a tenant and a
   tree the authority would accept, separated by one tab. It must print
   nothing; a line ending in a carriage return is accepted, and the loop
   drops the return.

   ```bash
   tr -d '\r' < "$EVIDENCE_DIR/kill-list.tsv" | LC_ALL=C grep -n -v -x -E $'[A-Za-z0-9._:/-]{1,256}\t[A-Za-z0-9._:/-]{1,256}'
   ```

   Then kill them. A kill that fails prints its error and the line it came
   from, and the loop goes on to the next line; the exit check lists every
   line left without a record. A refused kill prints only `authority did not
   acknowledge a commit`: the authority writes its reason, such as
   `revocation journal capacity exhausted`, to its own log.

   ```bash
   while IFS=$'\t' read -r TENANT TXN || [ -n "$TENANT" ]; do
     TXN=${TXN%$'\r'}
     tatarusctl kill --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
       --tenant="$TENANT" --kind transaction --value="$TXN" \
       --owner="$OPERATOR" --reason-code node-compromise \
       >> "$EVIDENCE_DIR/kills.jsonl" \
       || printf 'not killed: %s\t%s\n' "$TENANT" "$TXN" >&2
   done < "$EVIDENCE_DIR/kill-list.tsv"
   ```

8. Revoke the node's SVID. List the SPIRE registration entries that match the
   node's pod, from a shell that reaches the SPIRE server's admin socket (for
   example inside its pod):

   ```bash
   spire-server entry show -selector "k8s:pod-uid:$NODE_POD_UID" > "$EVIDENCE_DIR/spire-entries.txt"
   ```

   Manual: if an entry names this pod's UID, delete it with
   `spire-server entry delete -entryID <its id>` so that the node gets no new
   SVID. If the only entry that matches the node covers every replica, do not
   delete it: every enforcement point would fail when its SVID expires. Keep
   the node isolated instead and record why. Either way, the SVID the node
   already holds stays valid until it expires, at most one hour, and nothing
   refuses that SPIFFE ID before then. That residual hour is why the node
   stays isolated until it is removed.

   Not yet available: revoking the node's audit key and marking the interval
   in the ledger. The ledger records node keys (`tatarus-audit-ledger`) and
   `tatarus-node-state` can list a revoked key, but no Audit Ledger service or
   command revokes one, so the ledger would still accept checkpoints signed
   with it. Instead, record the key's identifier and the page's time in the
   incident record: every receipt and checkpoint signed with that key after
   that time is treated as forged when the ledger is reviewed.

9. Not yet available: counting the trees the node served as tainted, and
   re-signing their state per tenant from the Token Service's watermark
   (`OPS-050`, `OPS-051`). The procedure exists as a library function
   (`execute_compromise_resign_from_authority` in `tatarus-node-state`) with
   no service to run it in. Instead, the incident commander decides whether to
   kill every tree in `served-txns.txt` with step 7, which is stronger than
   taint (their users start new trees), or to accept the risk until
   re-signing exists. Step 7's capacity check holds here too: a spool can name
   far more trees than the journal has room for. Record the decision, who
   made it, and any tree left without a kill.

10. Save the verified revocation head now that the kills are in. Store a copy
    away from the authority's host: it proves the kills were retained. The
    journal must still hold the cluster's last retained head
    (`REVOCATION_CHECKPOINT`), so a journal that lost kills it held before
    cannot pass.

    ```bash
    tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
      --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
      --checkpoint "$REVOCATION_CHECKPOINT" > "$EVIDENCE_DIR/revocation-head.json"
    ```

11. When the incident lead agrees that the evidence in `$EVIDENCE_DIR` is
    complete, remove the pod. Its Deployment started a replacement on
    another host when step 3 took the pod's labels, with a new pod UID and a
    new SVID. Keep the host cordoned until it has been examined or rebuilt.

    ```bash
    kubectl delete pod "$NODE_POD" --namespace "$NODE_NAMESPACE"
    ```

## Exit check

The node is gone, or isolated with step 3's checks passing; its host takes
no new pods; and it has no SPIRE entry of its own:

```bash
kubectl get pod "$NODE_POD" --namespace "$NODE_NAMESPACE"                 # NotFound once step 11 has run
kubectl get node "$K8S_NODE" --output jsonpath='{.spec.unschedulable}'    # true
spire-server entry show -selector "k8s:pod-uid:$NODE_POD_UID"             # no entries
```

While the pod still runs, the two checks after step 3 must still print
nothing, and the connection from a client must still fail.

Every line of `kill-list.tsv` has a signed kill record, and the journal holds
the last of them in its place. The `comm` line prints each line left without
a record, so it must print nothing. `revocation-checkpoint --checkpoint`
replays the journal and refuses unless the record at the last kill's sequence
is that kill: `replay has not reached the retained revocation checkpoint`
means the journal is shorter, and `entry differs from the retained revocation
checkpoint` means it holds another record there. The records form a signed
hash chain, so the earlier kills hold their places too, unless the
authority's signing key was stolen.

```bash
jq -r --arg cluster "$CLUSTER" 'select(.body.stream == $cluster and .body.payload.selector.kind == "transaction") | .body.payload.selector | [.tenant, .value] | @tsv' "$EVIDENCE_DIR/kills.jsonl" | sort -u > "$EVIDENCE_DIR/killed.tsv"
tr -d '\r' < "$EVIDENCE_DIR/kill-list.tsv" | awk 'NF' | sort -u | comm -23 - "$EVIDENCE_DIR/killed.tsv"
jq -c -s --arg cluster "$CLUSTER" 'map(select(.body.stream == $cluster)) | max_by(.body.sequence) | {sequence: .body.sequence, hash}' "$EVIDENCE_DIR/kills.jsonl" > "$EVIDENCE_DIR/last-kill.json"
tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
  --freshness-key "$FRESHNESS_KEY" --checkpoint "$EVIDENCE_DIR/last-kill.json"
```

Then confirm that a watcher sees one of the kills. The last line must say
`revoked`; earlier lines may say `unavailable` while the watcher catches up:

```bash
read -r TENANT TXN < "$EVIDENCE_DIR/kill-list.tsv"
timeout 15 tatarusctl watch --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
  --freshness-key "$FRESHNESS_KEY" --tenant="$TENANT" --kind transaction --value="$TXN" > "$EVIDENCE_DIR/watch.jsonl"
tail -n 1 "$EVIDENCE_DIR/watch.jsonl"
```

Until the audit key can be revoked and state re-signed (steps 8 and 9), record
both as open in the incident record: the runbook is not complete without
them.

## Drill record

Unconfirmed: no drill has run. The node compromise and re-signing drill,
quarterly ([Drills](../deployment.md#drills)), measures both targets. Record
each run below with its date, where it ran, the measured times and whether
each target was met (`OPS-046`). A miss changes the steps or the target in the
same change (`OPS-047`).

| Date | Where | Run by | Contained in | Re-signed in, slowest tenant | Targets met | Record |
|---|---|---|---|---|---|---|
