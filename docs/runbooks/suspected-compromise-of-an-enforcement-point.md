# Suspected compromise of an enforcement point

> **Today:** no enforcement point or Token Service reads the kill list, and no
> command revokes a node's audit key or re-signs a tree yet
> ([Read this first](README.md#read-this-first)). The network isolation in
> step 3 is what stops the node. The kills record the decision so that
> enforcement applies it once it reads the list.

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

Isolating the node also ends every stream it carries; its clients reconnect
to other nodes. The restrictive records the node wrote, such as taint flags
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
   kubectl get pod "$NODE_POD" --namespace "$NODE_NAMESPACE" --output yaml > "$EVIDENCE_DIR/node-pod.yaml"
   kubectl logs "$NODE_POD" --namespace "$NODE_NAMESPACE" --all-containers --timestamps > "$EVIDENCE_DIR/node-logs.txt"
   export NODE_POD_UID=$(kubectl get pod "$NODE_POD" --namespace "$NODE_NAMESPACE" --output jsonpath='{.metadata.uid}')
   export K8S_NODE=$(kubectl get pod "$NODE_POD" --namespace "$NODE_NAMESPACE" --output jsonpath='{.spec.nodeName}')
   ```

3. Isolate the node and keep new pods off its host. The policy selects no pod
   until the label is set, so applying it first changes nothing else. A policy
   with no rules denies all traffic to and from the pods it selects. The pod
   is kept, not deleted, so it can still be examined; `kubectl` reaches it
   through the API server, which the policy does not block. Whether open
   connections are cut at once depends on the network plugin; the exit check
   confirms it.

   ```bash
   echo '{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"tatarusgate-isolate-suspect-node"},"spec":{"podSelector":{"matchLabels":{"tatarusgate.io/isolated":"true"}},"policyTypes":["Ingress","Egress"]}}' \
     | kubectl apply --namespace "$NODE_NAMESPACE" -f -
   kubectl label pod "$NODE_POD" --namespace "$NODE_NAMESPACE" tatarusgate.io/isolated=true
   kubectl cordon "$K8S_NODE"
   ```

4. Not yet available: a command that fetches a node's receipt spool. Where
   the spool lives depends on how the node is deployed, and no packaged
   deployment exists yet. Instead, copy the file the node writes its receipts
   to off the node, to `$EVIDENCE_DIR/receipts.spool.copy`, before step 11
   removes the pod: a spool on an `emptyDir` volume is deleted with it. Do not
   open the spool on the node with anything that can write to it.

5. Verify the copy against the node's enrolled key, then list the trees the
   node served and those it served in the 15 minutes before the page. The
   copy made by `install` is owned by you and writable by no one else, which
   `tatarusctl` requires.

   ```bash
   install -m 0600 "$EVIDENCE_DIR/receipts.spool.copy" "$EVIDENCE_DIR/receipts.spool"
   tatarusctl receipt-verify --spool "$EVIDENCE_DIR/receipts.spool" --node "$NODE_ID" --key "$NODE_RECEIPT_KEY" > "$EVIDENCE_DIR/receipt-head.json"
   jq -r '.body.payload.txn' "$EVIDENCE_DIR/receipts.spool" | sort -u > "$EVIDENCE_DIR/served-txns.txt"
   jq -r --argjson since "$(( STARTED_MS - 15 * 60 * 1000 ))" 'select(.body.payload.time_unix_ms >= $since) | .body.payload.txn' "$EVIDENCE_DIR/receipts.spool" | sort -u > "$EVIDENCE_DIR/recent-txns.txt"
   ```

   If `receipt-verify` says `wrong record domain or stream`, the node name is
   wrong. Any other refusal means the chain does not verify: keep both files
   and treat every tree in the spool as served in the last 15 minutes. Even a
   spool that verifies was signed with the key the node may have lost, and
   its times are the node's word, so these lists are a lower bound on the
   trees it could renew (`OPS-Q10`).

6. Not yet available: finding the tenant of each tree. Receipts name no
   tenant, a kill needs one, and the tenant of each tree is in the Token
   Service's delegation records, which no command reads yet. Instead, write
   `$EVIDENCE_DIR/kill-list.tsv` with one `tenant<TAB>txn` line for every txn
   in `recent-txns.txt`, taking each tenant from the Token Service's records.

7. Kill the trees the node could renew in the last 15 minutes, on the
   authority's host. Each kill prints its signed record, which is kept.
   Repeating a kill is safe: the authority returns the original record.

   ```bash
   while IFS=$'\t' read -r TENANT TXN; do
     tatarusctl kill --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
       --tenant "$TENANT" --kind transaction --value "$TXN" \
       --owner "$OPERATOR" --reason-code node-compromise \
       >> "$EVIDENCE_DIR/kills.jsonl"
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
   re-signing exists. Record the decision and who made it.

10. Save the verified revocation head now that the kills are in. Store a copy
    away from the authority's host: it proves the kills were retained.

    ```bash
    tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
      --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" > "$EVIDENCE_DIR/revocation-head.json"
    ```

11. When the incident lead agrees that the evidence in `$EVIDENCE_DIR` is
    complete, remove the pod. Its Deployment starts a replacement on another
    host, with a new pod UID and a new SVID. Keep the host cordoned until it
    has been examined or rebuilt.

    ```bash
    kubectl delete pod "$NODE_POD" --namespace "$NODE_NAMESPACE"
    ```

## Exit check

The node is gone or isolated, its host takes no new pods, it has no SPIRE
entry of its own, and every kill is in the journal the authority signs:

```bash
kubectl get pod "$NODE_POD" --namespace "$NODE_NAMESPACE"                 # NotFound once step 11 has run
kubectl get node "$K8S_NODE" --output jsonpath='{.spec.unschedulable}'    # true
spire-server entry show -selector "k8s:pod-uid:$NODE_POD_UID"             # no entries
echo "last kill: $(jq -s 'map(.body.sequence) | max' "$EVIDENCE_DIR/kills.jsonl") verified head: $(jq '.sequence' "$EVIDENCE_DIR/revocation-head.json")"
```

The verified head's sequence must be at least the last kill's. Then confirm
that a watcher sees one of the kills. The last line must say `revoked`;
earlier lines may say `unavailable` while the watcher catches up:

```bash
read -r TENANT TXN < "$EVIDENCE_DIR/kill-list.tsv"
timeout 15 tatarusctl watch --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
  --freshness-key "$FRESHNESS_KEY" --tenant "$TENANT" --kind transaction --value "$TXN" > "$EVIDENCE_DIR/watch.jsonl"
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
