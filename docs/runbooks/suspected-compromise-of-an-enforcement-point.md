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
action: two platform administrators, a stated reason, security paged, and a
receipt. No command writes that receipt yet, so record the action in the
incident record. A kill entry cannot stop a gateway, because the kill depends
on it ([Who may kill](../spec/architecture.md#who-may-kill)).

## Target

Contained in 5 minutes: the node's SVID and audit key are revoked and the node is drained. State re-signed in 15 minutes per tenant

The containment clock starts at the page (`PAGED_AT`). The specification
does not say when a runbook's clock starts (`OPS-Q9`), so this runbook takes
the earliest moment its owner can act. The re-signing clock starts for each
tenant when that tenant's re-signing starts, which is what the drill
measures (`OPS-050`). Three parts of the target are not met yet. Revoking
the audit key (step 8) and re-signing (step 9) have no command. And nothing
revokes the SVID the node holds: step 3 removes the node's SPIRE
registration so that it gets no new one, but the one it holds stays valid
for up to an hour, and a node whose SVID comes from an entry shared with
the other replicas keeps getting new ones until its pod is removed. Until
then, this runbook can isolate the node but cannot meet the target.

`OPS-049`'s drill also expects the node's SVID on the revocation list. This
runbook removes the node's SPIRE registration instead (step 3) and kills no
SVID. The specification lets no kill entry revoke the gateway (see Owner),
and makes no exception for one instance of it, by `pod_uid`, although
`tatarusctl kill --kind instance` would accept one. A kill of the workload
would also stop every replica, since they all share the node's SPIFFE ID.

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
   node's SPIFFE ID from your own record of enrolled nodes, never from the
   node: a compromised node can report anything it likes. Ask now for the
   `pods/exec` grant on the SPIRE server pod, which the README says to give
   for the incident only, so that it is in place by step 2. The last line
   records when work started, once: run again, it keeps the first time.

   ```bash
   export NODE_POD=gateway-7d9f8-abcde                  # the suspect enforcement point's pod
   export NODE_NAMESPACE=tatarusgate-system             # the namespace it runs in
   export NODE_SPIFFE_ID=spiffe://example.org/tatarusgate/gateway       # the SPIFFE ID it was enrolled under
   [ -s "${EVIDENCE_DIR:?}/started-at" ] || date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

   Steps 7 and 10, and the part of the exit check that reads the journal,
   run on the authority's host, as the README explains. Every other step
   runs in your own shell, which reaches the cluster with `kubectl` and the
   SPIRE server with `spire`. Keep this incident's files under one name: in
   any later shell, set the README's variables but give `EVIDENCE_DIR` this
   incident's directory rather than run the two lines that make a new one.
   In your own shell, that is the path `echo "$EVIDENCE_DIR"` prints here.
   On the authority's host, the account that runs `tatarusctl serve` can
   have another home, so use a directory with the same last part under its own
   home: `$HOME/` and the name `basename "$EVIDENCE_DIR"` prints here.
   Create it once and copy `paged-at` there, as the README says. In a later
   shell of your own, steps 1 and 2 are run again. They replace nothing
   that was recorded, and set the variables from what step 2 saved, but
   they fill any of step 2's files that was left empty, such as a SPIRE
   listing refused before the grant. So before you run them again, list
   those files, and record each name it prints as filled late, with the
   time:

   ```bash
   for F in node-pod.json node-logs.txt spire-entries.json spire-entries-by-id.json; do [ -s "${EVIDENCE_DIR:?}/$F" ] || echo "$F"; done
   ```

2. Record the pod, the host it runs on and its SPIRE registration before
   anything changes. The logs are the node's own account and may lie; they
   are kept as evidence, not trusted. The two `spire` lines save the entries
   that name the pod's UID, which are the node's own, and every entry that
   issues its SPIFFE ID. They run before step 3 because a registrar can
   withdraw an entry when the pod's labels change, and the record of it would
   go with it. Each line that records skips a file that already holds
   something, so running this step again never replaces what was taken before
   step 3; the `export` lines read only the saved record.

   ```bash
   [ -s "${EVIDENCE_DIR:?}/node-pod.json" ] || kubectl get pod "${NODE_POD:?}" --namespace "${NODE_NAMESPACE:?}" --output json > "$EVIDENCE_DIR/node-pod.json"
   [ -s "${EVIDENCE_DIR:?}/node-logs.txt" ] || kubectl logs "${NODE_POD:?}" --namespace "${NODE_NAMESPACE:?}" --all-containers --timestamps > "$EVIDENCE_DIR/node-logs.txt"
   export NODE_POD_UID=$(jq -r '.metadata.uid // empty' "$EVIDENCE_DIR/node-pod.json")
   export NODE_POD_IP=$(jq -r '.status.podIP // empty' "$EVIDENCE_DIR/node-pod.json")
   export K8S_NODE=$(jq -r '.spec.nodeName // empty' "$EVIDENCE_DIR/node-pod.json")
   [ -s "${EVIDENCE_DIR:?}/spire-entries.json" ] || spire entry show -selector "k8s:pod-uid:${NODE_POD_UID:?}" -output json > "$EVIDENCE_DIR/spire-entries.json"
   [ -s "${EVIDENCE_DIR:?}/spire-entries-by-id.json" ] || spire entry show -spiffeID "${NODE_SPIFFE_ID:?}" -output json > "$EVIDENCE_DIR/spire-entries-by-id.json"
   ```

   If the `spire` lines fail, for example with `Forbidden` because the grant
   has not arrived, go on to step 3 rather than wait for it: its isolation is
   what stops the node. Run this step again once the grant is in place,
   before step 3's delete, and record that the SPIRE listings were taken
   after the relabelling, when a registrar may already have withdrawn an
   entry.

3. Isolate the node and remove its SPIRE registration. Network policies only
   add allowed traffic: a policy with no rules isolates a pod only from what
   no other policy that selects the pod allows, and a gateway's own policies
   allow its clients and backends. So the pod gives up every label, as
   recorded in step 2, and keeps only `tatarusgate.io/isolated=true`. That
   takes it out of every Service, out of every policy that selects it by
   label, and out of its Deployment, which starts a replacement. The host is
   cordoned first, so the replacement lands on another one. The pod itself
   keeps running, so it can still be examined; `kubectl` reaches it through
   the API server, which no policy blocks.

   That holds for a Deployment. A DaemonSet's pods tolerate a cordon, so its
   replacement would start on this same host. So first, if the pod belongs
   to a DaemonSet, the line below taints the host with a taint its pods do
   not tolerate; for any other pod it prints `false` and does nothing. Read
   their tolerations in `node-pod.json` before you rely on it: one with
   `operator: Exists` and no key tolerates this taint unless it names an
   effect other than `NoSchedule`.

   ```bash
   jq -e 'any(.metadata.ownerReferences[]?; .kind == "DaemonSet")' "${EVIDENCE_DIR:?}/node-pod.json" && kubectl taint node "${K8S_NODE:?}" tatarusgate.io/quarantine=true:NoSchedule
   ```

   Manual: if the DaemonSet's pods tolerate the taint, only a change to the
   DaemonSet, or an admission policy that refuses its pods on this host,
   keeps its replacement off this host. The incident commander decides
   whether to change its node affinity, which restarts its pods on every
   host, to add such a policy, or to let the replacement run here, and
   records the decision.

   ```bash
   kubectl cordon "${K8S_NODE:?}"
   kubectl get networkpolicies,services,endpointslices --namespace "${NODE_NAMESPACE:?}" --output yaml > "${EVIDENCE_DIR:?}/network-before.yaml"
   echo '{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"tatarusgate-isolate-suspect-node"},"spec":{"podSelector":{"matchLabels":{"tatarusgate.io/isolated":"true"}},"policyTypes":["Ingress","Egress"]}}' \
     | kubectl apply --namespace "${NODE_NAMESPACE:?}" -f -
   kubectl label pod "${NODE_POD:?}" --namespace "${NODE_NAMESPACE:?}" --overwrite \
     $(jq -r '.metadata.labels // {} | keys[] | select(. != "tatarusgate.io/isolated") | . + "-"' "$EVIDENCE_DIR/node-pod.json") \
     tatarusgate.io/isolated=true
   ```

   Remove the node's own SPIRE registration next, so that it gets no new
   SVID. The line below deletes each entry that step 2 found under the pod's
   UID; such an entry matches no other pod. It stops with an error if step 2
   saved no listing. A registrar may already have withdrawn an entry when the
   labels changed; its delete then prints `Failed to delete entry with ID` and
   the reason, and the check at the end of this step shows what remains.

   ```bash
   jq -r -s '.[0].entries[].id' "${EVIDENCE_DIR:?}/spire-entries.json" | while read -r ID; do spire entry delete -entryID "$ID"; done
   ```

   If `spire-entries.json` lists no entry, the node has no entry of its own:
   its SVID comes from an entry in `spire-entries-by-id.json` that names no
   pod UID and so covers every replica. Do not delete that one: every
   enforcement point would fail when its SVID expires. Such an entry still
   matches the isolated pod, unless it selects on a label that step 3
   removed, so the SPIRE agent on the host keeps giving the node a new SVID
   for as long as its pod runs, and the last check of this step prints
   `true` all the same. Treat it as a failed check (see the end of this
   step) and record why. If `spire-entries-by-id.json` holds no entry
   either, the pod UID or the SPIFFE ID is wrong: check both against your
   record. Neither reading holds for listings that step 2 took after the
   relabelling, because the grant came late: a registrar may already have
   withdrawn the node's own entry, so an empty `spire-entries.json` does not
   show that the node had none, and a `spire-entries-by-id.json` that holds
   only the other replicas' entries does not show that a value is wrong.
   Record that the listings were late. An entry in them that names no pod
   UID is still shared, as above, and the last check of this step shows
   whether an entry of the node's own remains. Even once the node gets no new SVID, the one it holds stays valid
   until it expires, at most one hour, and nothing refuses that SPIFFE ID
   before then. That residual hour is why the node stays isolated until it
   is removed.

   Then check that the isolation holds. Each line must print `true`, and
   prints nothing when it cannot run, as when `kubectl` is refused or the
   API server cannot be reached. The first shows that `kubectl` reaches the
   cluster the suspect pod is in: in another context, the lists below would
   be empty and look clean. The second prints every EndpointSlice that
   still routes to the pod, then `false`. The third prints every policy in
   the namespace that still selects the pod and allows it something, such
   as one that selects every pod, then `false`; it stops with an error if
   the list lacks the isolating policy above. Neither sees a policy of the
   network plugin itself, or one that applies to the whole cluster: check
   those by the plugin's own means.

   ```bash
   kubectl get pod "${NODE_POD:?}" --namespace "${NODE_NAMESPACE:?}" --output json | jq -e --arg uid "${NODE_POD_UID:?}" '.metadata.uid == $uid'
   kubectl get endpointslices --all-namespaces --output json | jq -r -e --arg uid "${NODE_POD_UID:?}" --arg ip "${NODE_POD_IP:?}" '[.items[] | select(any(.endpoints[]?; .targetRef.uid? == $uid or any(.addresses[]?; . == $ip))) | "\(.metadata.namespace)/\(.metadata.name)"] | if . == [] then true else (.[], false) end'
   kubectl get networkpolicies --namespace "${NODE_NAMESPACE:?}" --output json | jq -r -e --argjson labels '{"tatarusgate.io/isolated":"true"}' 'if any(.items[]; .metadata.name == "tatarusgate-isolate-suspect-node") | not then error("the isolating policy is not in this list") else . end | [.items[] | select(.spec.podSelector as $s | (($s.matchLabels // {}) | to_entries | all(.key as $k | $labels[$k] == .value)) and (($s.matchExpressions // []) | all(.key as $k | if .operator == "In" then any(.values[]; . == $labels[$k]) elif .operator == "NotIn" then all(.values[]; . != $labels[$k]) elif .operator == "Exists" then $labels | has($k) else ($labels | has($k) | not) end))) | select((.spec.ingress // []) != [] or (.spec.egress // []) != []) | .metadata.name] | if . == [] then true else (.[], false) end'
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

   Last, at least a minute after the delete, so that a registrar has had time
   to act, list the node's own entries again. The line must print `true`.
   `false` means that a registrar such as `spire-controller-manager` made an
   entry again because the pod still matches what it registers, so the node
   keeps getting fresh SVIDs until its pod is removed.

   ```bash
   spire entry show -selector "k8s:pod-uid:${NODE_POD_UID:?}" -output json | jq -e '.entries == []'
   ```

   If a check fails or cannot be done within the 5-minute target, the node
   has not been shown to be contained: copy the spool (step 4), then remove
   the pod (step 11) at once, taking only the short capture and the spool
   check that step 11 allows for this case. Do the same unless you know that the network
   plugin cuts connections that were open before step 3. Removing the pod
   loses what is only in its memory; leaving it reachable leaves it serving.

4. Not yet available: a command that fetches a node's receipt spool. Where
   the spool lives depends on how the node is deployed, and no packaged
   deployment exists yet. Instead, copy the file the node writes its receipts
   to off the node, to `$EVIDENCE_DIR/receipts.spool.copy`, before step 11
   removes the pod: a spool on an `emptyDir` volume is deleted with it. Copy
   it from the host's side, so that no program in the suspect container
   touches it. `kubectl cp` runs `tar` inside the container and unpacks its
   output on your machine, and `kubectl exec ... cat` runs the container's
   own `cat`; in a compromised container, both are the attacker's. By
   default an `emptyDir` volume is the directory named after the volume under
   `/var/lib/kubelet/pods/$NODE_POD_UID/volumes/kubernetes.io~empty-dir/` on
   `$K8S_NODE`. `kubectl debug node/$K8S_NODE`, with an image that has GNU
   coreutils, pinned by digest, and a command such as `sleep 600`, starts a
   pod on that host that sees its files under `/host`. That pod shares the
   host's namespaces and mounts its root, so a namespace that enforces the
   `baseline` or `restricted` Pod Security level refuses it: start it with
   `--namespace` in one kept at `privileged` for node debugging, where you may
   create pods and exec into them. Try both in the drill, since step 3's
   fallback waits on this copy.

   The debug pod reads as root, and the container decides what sits at the
   spool's path: a symbolic link to a host file, such as the kubelet's key,
   or a pipe that never ends. So run each command in that pod through
   `kubectl exec`, without `-t`, which would change line endings, and save
   its output in `$EVIDENCE_DIR`. First save `ls -la` of the volume's
   directory and `stat -c '%F %s'` of the spool, which follows no link. Only
   if that names a regular file, `regular file` or `regular empty file`,
   copy it to `receipts.spool.copy` with
   `timeout 60 dd if=<spool> iflag=nofollow bs=1M count=800 status=none`:
   `nofollow` refuses a link put there since the `stat`, and 800 MiB is more
   than a spool can hold, since it can name up to 100,000 receipts of at most
   8 KiB. Anything else at that path, such as a link or a pipe, is
   tampering: record it, and skip steps 5 and 6. Write an empty
   `kill-list.tsv` instead, and record the kills as open in the incident
   record, because the spool was tampered with; step 7 then issues no kill.
   A regular file whose copy reaches 800 MiB is tampering too, but its first
   records may still be the node's: run step 5 on the copy, which will not
   verify, so step 6 takes `served-txns.txt` and step 7's capacity rule
   applies, and record the kills as open whatever step 7 issues. Do not make the debug pod
   privileged, so that a device the container puts at that path after the
   `stat` cannot be one that holds the host's data, such as a disk. A spool
   in a subdirectory of the volume, rather than at its top, can still be
   swapped through a linked directory between the two commands: record its
   path.

   The copy is whole only if the `kubectl exec` that ran `dd` exited 0 and
   the copy, as `stat -c %s "$EVIDENCE_DIR/receipts.spool.copy"` prints its
   size, is at least the size the first `stat` printed. It can be larger,
   since the node may have written in between. A copy that `timeout`
   stopped, or whose stream dropped, ends early, and step 5 cannot tell: it
   reads the newest receipts, the ones it lists, as never written. So if
   either test fails, rename the copy with the time and copy again. If the
   new copy fails too, keep both, put the larger one back at
   `receipts.spool.copy` for step 5, record how many bytes it falls short of
   the first `stat`, record the spool as cut short, and keep the kills open
   (see the exit check).

   On every path, delete this debug pod when you are done with it, and
   record that you did; step 11's privileged pod is a separate one. Do not
   open the spool on the node with anything that can write to it.

5. Verify the copy against the node's enrolled key, then list the trees the
   node served and those it served from 15 minutes before the page on, by
   the time in `paged-at`. Take the node's name and receipt public key from
   your own record of enrolled node keys, never from the node: a compromised
   node can report any key it likes. The copy made by `install` is owned by
   you and writable by no one else, which `tatarusctl` requires. A copy taken
   while the node was writing can end partway through a record, which
   `receipt-verify` refuses as an `incomplete journal record`. So the two
   lines after `install` set a partial last line aside in `partial-line.txt`
   and keep the complete lines in `receipts.spool`; a copy that ends in a
   newline passes whole. The lists are read line by line, so a damaged line
   cannot hide the lines after it: a line with no readable tree goes to
   `unreadable-lines.txt`, and any tree that can still be read from it, or
   from the partial line, to `unreadable-txns.txt`.

   ```bash
   export NODE_ID=gateway-7d9f8-abcde                   # the node name its receipts are signed under
   export NODE_RECEIPT_KEY=/etc/tatarus/nodes/gateway-7d9f8-abcde.pub   # its enrolled receipt key
   install -m 0600 "${EVIDENCE_DIR:?}/receipts.spool.copy" "$EVIDENCE_DIR/receipts.spool"
   { [ -n "$(tail -c 1 "$EVIDENCE_DIR/receipts.spool.copy")" ] && tail -n 1 "$EVIDENCE_DIR/receipts.spool.copy"; } > "$EVIDENCE_DIR/partial-line.txt"
   head -c -"$(wc -c < "$EVIDENCE_DIR/partial-line.txt")" "$EVIDENCE_DIR/receipts.spool.copy" > "$EVIDENCE_DIR/receipts.spool"
   tatarusctl receipt-verify --spool "${EVIDENCE_DIR:?}/receipts.spool" --node "$NODE_ID" --key "$NODE_RECEIPT_KEY" > "$EVIDENCE_DIR/receipt-head.json"
   jq -e '.sequence > 0' "$EVIDENCE_DIR/receipt-head.json"
   jq -R -r 'fromjson? | (.body.payload.txn)? | strings' "${EVIDENCE_DIR:?}/receipts.spool" | sort -u > "${EVIDENCE_DIR:?}/served-txns.txt"
   PAGED=$(cat "${EVIDENCE_DIR:?}/paged-at") && SINCE=$(( ( $(date -u -d "${PAGED:?}" +%s) - 15 * 60 ) * 1000 )) && jq -R -r --argjson since "$SINCE" 'fromjson? | select((.body.payload.time_unix_ms)? >= $since) | (.body.payload.txn)? | strings' "$EVIDENCE_DIR/receipts.spool" | sort -u > "$EVIDENCE_DIR/recent-txns.txt"
   jq -R -r 'select([fromjson? | (.body.payload.txn)? | strings] == [])' "${EVIDENCE_DIR:?}/receipts.spool" > "$EVIDENCE_DIR/unreadable-lines.txt"
   cat "${EVIDENCE_DIR:?}/unreadable-lines.txt" "$EVIDENCE_DIR/partial-line.txt" | grep -o '"txn":"[A-Za-z0-9._:/-]*"' | cut -d '"' -f 4 | sort -u > "$EVIDENCE_DIR/unreadable-txns.txt"
   ```

   The `jq -e` line must print `true`; it prints nothing when
   `receipt-verify` refuses. If `receipt-verify` says `wrong record domain or
   stream`, the node name is wrong. Any other refusal means the chain does
   not verify: keep the files and treat every tree in the spool as served in
   the last 15 minutes, so step 6 takes `served-txns.txt` rather than
   `recent-txns.txt`. Do the same whenever `unreadable-lines.txt` is not
   empty, and record how many lines it holds. A partial last line alone is
   no reason to, since a copy taken while the node wrote ends that way;
   record it.

   `false` means the copy holds no complete receipt: step 4's copy failed,
   which leaves an empty file, or the node emptied its spool, which it can do
   once step 3 has warned it. Look at the spool's size from a debug pod as in
   step 4. If it holds anything, rename the copy with the time and copy it
   again. If it is empty on the host, the receipts cannot name the trees the
   node served: record that, and record the kills as open in the incident
   record. Do the same if `recent-txns.txt` is empty and `served-txns.txt`
   is not while the node was serving in the window: its spool was cut short.
   Even a spool that verifies was signed with the key the node may have lost,
   and its times are the node's word, so these lists are a lower bound on the
   trees it could renew (`OPS-Q10`).

6. Not yet available: finding the tenant of each tree. Receipts name no
   tenant, a kill needs one, and the tenant of each tree is in the Token
   Service's delegation records, which do not exist yet: no Token Service is
   built. Instead, take the tenants from your deployment's own record of the
   namespaces assigned to this node, never from the node: a tenant is a
   namespace, and the specification lets a node exchange only for the
   namespaces assigned to it. Write `$EVIDENCE_DIR/kill-list.tsv` with one
   `tenant<TAB>txn` line for every txn in `recent-txns.txt`, or in
   `served-txns.txt` where step 5 says so, and in `unreadable-txns.txt`,
   under each of those namespaces. The receipts cannot tell which namespace
   a tree is in, so a node with several gets a line per txn under each. A
   line whose tenant is not its tree's matches no tree, because a txn is
   random, but it takes a journal entry, which step 7's capacity check
   counts. If you have no record of the node's namespaces, write an empty
   `kill-list.tsv`, and record every txn as not killed and the kills as open
   in the incident record.

   Two gaps stay open until the Token Service's records exist. A tree in a
   namespace your record leaves out is not killed. And the node writes and
   signs its own spool, so it can name trees it never served: a kill for one
   of those stops nothing, or ends a live tree of the same tenant, whose users
   then start a new one, and either way takes a journal entry. Record both in
   the incident record.

7. Kill the trees the node could renew in the last 15 minutes, on the
   authority's host. Each kill prints its signed record, which is kept.
   Repeating a kill is safe: the authority returns the original record and
   takes no new entry.

   Copy `kill-list.tsv` from your own shell into `$EVIDENCE_DIR` on the
   authority's host first. Run the line below in both places: it must print
   the same sum, or the copy is not the list that step 6 wrote.

   ```bash
   sha256sum "${EVIDENCE_DIR:?}/kill-list.tsv"
   ```

   Then check that the kills fit. A spool can name up to 100,000 receipts,
   but a journal holds at most 10,000 entries and frees none, and once it is
   full every later kill in that cluster is refused, the operator's too
   ([known limit I8](../kernel/known-limits.md)). This runbook leaves at
   least 2,000 entries free, the size of the operator reserve, so the line
   below must print at least 2000. Step 9 can run this step again, so the
   head it saves is named after the time it was taken.

   ```bash
   STAMP=$(date -u +%Y%m%dT%H%M%SZ)
   tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" > "${EVIDENCE_DIR:?}/revocation-head-before-$STAMP.json" \
     && echo "free after these kills: $(( 10000 - $(jq '.sequence' "$EVIDENCE_DIR/revocation-head-before-$STAMP.json") - $(grep -c '' "$EVIDENCE_DIR/kill-list.tsv") ))"
   ```

   `journal has no revocation entries` means none are in use, so 10,000 less
   the lines of `kill-list.tsv` stay free. A tree this cluster has already
   killed takes no entry, so the number printed is a floor. If it is below
   2,000, no selector covers only the trees of one node: the incident
   commander chooses the lines to keep and records the rest as not killed.
   Today the isolation in step 3 is what stops the node.

   A kill cannot be lifted, so check the list before any kill is issued. The
   line below prints every line of `kill-list.tsv` that is not a tenant and a
   tree the authority would accept, separated by one tab, and then prints
   `true` only if it found none and both commands ran, so it must print
   `true` and nothing else. A missing `kill-list.tsv` prints no `true`; an
   empty one passes. A line ending in a carriage return is accepted, and the
   loop drops the return.

   ```bash
   tr -d '\r' < "${EVIDENCE_DIR:?}/kill-list.tsv" | LC_ALL=C grep -n -v -x -E $'[A-Za-z0-9._:/-]{1,256}\t[A-Za-z0-9._:/-]{1,256}'; [ "${PIPESTATUS[*]}" = "0 1" ] && echo true
   ```

   Only a namespace owner, inside the namespace, or a user, for their own
   delegations, may kill alone; any other kill needs two people or the
   incident commander ([Who may kill](../spec/architecture.md#who-may-kill)).
   So the incident commander, or a second person who has checked the list,
   approves it before any kill is issued, and the incident record names
   them.

   Then kill them. A kill that fails prints its error and the line it came
   from, and the loop goes on to the next line; the exit check lists every
   line left without a record. A refused kill prints only `authority did not
   acknowledge a commit`: the authority writes its reason, such as
   `revocation journal capacity exhausted`, to its own log. The first line
   creates `kills.jsonl` even when the list is empty, so that the exit check
   can tell an empty list from a step that never ran.

   ```bash
   touch "${EVIDENCE_DIR:?}/kills.jsonl"
   while IFS=$'\t' read -r TENANT TXN || [ -n "$TENANT" ]; do
     TXN=${TXN%$'\r'}
     tatarusctl kill --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
       --tenant="$TENANT" --kind transaction --value="$TXN" \
       --owner="$OPERATOR" --reason-code node-compromise \
       >> "$EVIDENCE_DIR/kills.jsonl" \
       || printf 'not killed: %s\t%s\n' "$TENANT" "$TXN" >&2
   done < "$EVIDENCE_DIR/kill-list.tsv"
   ```

8. Not yet available: revoking the node's audit key and marking the interval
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
   kill every tree in `served-txns.txt`, which is stronger than taint (their
   users start new trees), or to accept the risk until re-signing exists. To
   kill them, add to `kill-list.tsv`, as in step 6, the lines for every txn in
   `served-txns.txt` that it does not hold yet, then run step 7 again and then
   step 10. Step 7's capacity check holds here too: a spool can name far more
   trees than the journal has room for. Record the decision, who made it, and
   any tree left without a kill.

10. Save the verified revocation head now that the kills are in. If
    `kill-list.tsv` is empty, no kill was issued: skip this step. The journal
    must still hold the cluster's last retained head
    (`REVOCATION_CHECKPOINT`), so a journal that lost kills it held before
    cannot pass. Step 9 can run this step again, so the head is named after
    the time it was taken.

    ```bash
    tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
      --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
      --checkpoint "$REVOCATION_CHECKPOINT" > "${EVIDENCE_DIR:?}/revocation-head-$(date -u +%Y%m%dT%H%M%SZ).json"
    ```

    Store a copy of the heads and of `kills.jsonl` away from the authority's
    host, in `$EVIDENCE_DIR` in your own shell: they prove the kills were
    retained. Run the line below on both hosts; each file must show the same
    sum in both places. The head this step wrote last, never a
    `revocation-head-before-` one, also goes to the store that
    `REVOCATION_CHECKPOINT` is fetched from: it becomes the next
    `$REVOCATION_CHECKPOINT`.

    ```bash
    sha256sum "${EVIDENCE_DIR:?}/kills.jsonl" "$EVIDENCE_DIR"/revocation-head-*.json
    ```

11. Capture what the pod holds that no step above keeps, then remove the
    pod.

    Not yet available: a command that captures a container's state before
    its pod is removed. Deleting the pod destroys what no step above keeps:
    the container's writable layer, where dropped tools and changed files
    are, the pod's other `emptyDir` volumes, its processes and their
    executables, its open connections, and the kubelet's log files for the
    pod. Instead, capture them first from the host's side, through a debug
    pod as in step 4, never with the container's own tools. Reading the
    executable of a process that runs as another user, and entering its
    network namespace, need more than step 4's pod may have, so start a
    second debug pod that is privileged, or has at least the `SYS_PTRACE`
    and `SYS_ADMIN` capabilities: `kubectl debug node/$K8S_NODE` with
    `--profile=sysadmin`, where your kubectl has that profile, in the
    namespace kept for node debugging, with an image pinned by digest and a
    command such as `sleep 600`. It does not touch the spool, so it can
    start while step 4's copy runs. Its image needs `crictl`, `tar`,
    `nsenter` and `ss`. `crictl` needs the runtime's socket under `/host`,
    given as `--runtime-endpoint unix:///host/run/containerd/containerd.sock`
    for containerd. Try all of this in the drill, as for step 4. Delete
    this pod when the capture ends, since it holds the host's root and the
    runtime's socket, and record that you did.

    Two kinds of output come out of it. Save these in `$EVIDENCE_DIR`, each
    as a file: a `tar` archive of the directory
    `/var/log/pods/<namespace>_<pod>_<uid>`; for each of the container's
    processes, the SHA-256 of `/proc/<pid>/exe`; and its connections, with
    `nsenter -t <pid> -n ss -tanp`. The rest can hold the node's keys and
    tokens: `crictl inspect` shows a container's environment, a command line
    can carry a credential, and so can the volumes, the writable layer and
    the container's memory. So write `crictl inspect` of each of the pod's
    containers, each process's command line, `tar` archives of the volumes
    and the writable layer (`tar` keeps a symbolic link as a link instead of
    following it), and a checkpoint of the container's memory where your
    cluster supports one, straight to the platform's restricted forensic
    store, never into or through `$EVIDENCE_DIR`, and record their SHA-256
    sums in `$EVIDENCE_DIR`. The pod records step 2 and the block below save
    hold the literal values of the containers' environment, though not
    values drawn from a Secret, and the exit check reads them where they
    are. Where a deployment puts a credential in a literal value, handle
    this `$EVIDENCE_DIR` as you would the store, and record that as a
    finding against the deployment. Then the incident
    lead checks what was captured against this list, and agrees that it is
    complete before the pod is removed. The incident record names them and
    lists what was not captured.

    When step 3's fallback sends you here, the pod may still be serving, so
    do not wait for the whole capture or for the lead: containment comes
    first, and the writable layer, the other volumes and the memory are
    lost with the pod. From the second debug pod, save in this order, where
    the paragraph above says: `crictl ps` and `crictl inspect` of each of
    the pod's containers, which give the PIDs the rest need (record the
    PIDs); then each process's connections; then its command line and the
    SHA-256 of its executable. Meanwhile, in your own shell, run step 5's
    block on step 4's copy: it takes seconds, and if its `jq -e` line
    prints `false` the spool can still be copied again while the pod
    exists. Stop two minutes after step 4's last copy attempt ended,
    whatever is left, and run the block below. Record in the incident
    record each item of the list above that was not captured, and that the
    pod was removed without the lead's agreement.

    Then capture its logs again: they hold what it wrote since step 2, and
    the logs of a container that restarted are kept only while the pod
    exists. Then record a SHA-256 sum of every evidence file, so that a
    later copy can be checked against it. The last line reads the pod's UID
    again and deletes the pod only if it is still the UID that step 2
    recorded, so a new pod given the same name is not removed by mistake. A
    Deployment started a replacement on another host when step 3 took the
    pod's labels, with a new pod UID and a new SVID; a DaemonSet started one
    on this host unless step 3's taint kept it off. Keep the host cordoned,
    and tainted for a DaemonSet, until it has been examined or rebuilt.

    ```bash
    STAMP=$(date -u +%Y%m%dT%H%M%SZ)
    kubectl get pod "${NODE_POD:?}" --namespace "${NODE_NAMESPACE:?}" --output json > "${EVIDENCE_DIR:?}/node-pod-$STAMP.json"
    kubectl logs "${NODE_POD:?}" --namespace "${NODE_NAMESPACE:?}" --all-containers --timestamps > "${EVIDENCE_DIR:?}/node-logs-$STAMP.txt"
    for C in $(jq -r '.status.containerStatuses[]? | select(.restartCount > 0) | .name' "${EVIDENCE_DIR:?}/node-pod-$STAMP.json"); do
      kubectl logs "${NODE_POD:?}" --namespace "${NODE_NAMESPACE:?}" --container "$C" --previous --timestamps > "$EVIDENCE_DIR/node-logs-$C-previous-$STAMP.txt"
    done
    (cd "${EVIDENCE_DIR:?}" && FILES=(*) && sha256sum -- "${FILES[@]}" > "sha256sums-$STAMP.txt")
    kubectl get pod "${NODE_POD:?}" --namespace "${NODE_NAMESPACE:?}" --output jsonpath='{.metadata.uid}' | grep -q -x -F "${NODE_POD_UID:?}" \
      && kubectl delete pod "${NODE_POD:?}" --namespace "${NODE_NAMESPACE:?}"
    ```

## Exit check

The node is gone, or isolated with step 3's checks passing; its host takes
no new pods; and it has no SPIRE entry of its own. A node whose SVID comes
from an entry shared with the other replicas counts as contained only once
it is gone (step 3). Run these in your own shell, after steps 1 and 2 if
the shell is a new one. Each line must print `true`, except that the first
prints `false` while the pod is kept isolated:

```bash
kubectl get pods --namespace "${NODE_NAMESPACE:?}" --output json | jq -e --arg uid "${NODE_POD_UID:?}" 'all(.items[]; .metadata.uid != $uid)'   # true once step 11 has run
kubectl get node "${K8S_NODE:?}" --output json | jq -e '.spec.unschedulable == true'   # true
kubectl get pods --all-namespaces --field-selector spec.nodeName="${K8S_NODE:?}" --output json | jq -e --slurpfile pod "${EVIDENCE_DIR:?}/node-pod.json" --arg uid "${NODE_POD_UID:?}" 'if $pod[0].metadata.uid != $uid or ($pod[0].metadata.labels // {} | has("tatarusgate.io/isolated")) then error("node-pod.json is not the record step 2 took") else [$pod[0].metadata.ownerReferences[]?.uid] as $owners | all(.items[].metadata.ownerReferences[]?; .uid as $u | $owners | all(. != $u)) end'   # true
spire entry show -selector "k8s:pod-uid:${NODE_POD_UID:?}" -output json | jq -e '.entries == []'   # true
```

The first line looks for the pod by the UID that step 2 recorded, not by its
name, which a new pod can take. The third looks for a replacement on the
host: no pod there may belong to the ReplicaSet or DaemonSet that started
the suspect pod, as step 2 recorded it; step 3's relabelling released the
suspect pod itself from it. It stops with an error unless `node-pod.json`
is that record, taken before step 3: an empty record, or one taken after the
relabelling, names no owner and would pass whatever runs on the host. A
replacement whose tolerations cover the cordon, as a DaemonSet's do, can
start there unless step 3's taint keeps it off, and then this line prints
`false`; that is accepted only where the incident commander recorded, in
step 3, the decision to let it run there. The last line can print `true`
before step 11 only where no registrar makes the entry again, and it proves
nothing for a node whose SVID comes from a shared entry. Compare it with the
two listings step 2 saved, and record, for each entry of `spire-entries.json`
and each entry of `spire-entries-by-id.json` that names no pod UID, whether
step 3 deleted it or kept it, and why. The other entries of the second
listing belong to the other replicas. While the pod still runs, the three
isolation checks of step 3 must still print `true`, and the connection from
a client must still fail.

Every line of `kill-list.tsv` has a signed kill record, and the journal holds
the last of them in its place. Run these on the authority's host. The `comm`
line prints each line left without a record, and then `true` only if there
is none, `kills.jsonl` exists and each command of the line ran, so it must
print `true` and nothing else.
`revocation-checkpoint --checkpoint` replays the journal and refuses unless
the record at the last kill's sequence is that kill: `replay has not reached
the retained revocation checkpoint` means the journal is shorter, and `entry
differs from the retained revocation checkpoint` means it holds another
record there. The records form a signed hash chain, so the earlier kills
hold their places too, unless the authority's signing key was stolen.

Whatever `kill-list.tsv` holds, record the kills as open if step 4 found
the spool tampered with or cut short, step 5 found it empty or cut short,
or step 6 found no tenant for some trees: the missing receipts are the
newest, so the list names fewer trees than the node could renew, and the
lines below can all pass on it.

If `kill-list.tsv` is empty, no kill was issued, so the `comm` line prints
only `true`, and there is no last kill to pin and none to watch: skip the last
two commands and the watch below, and record why in the incident record.
Only one reason lets the record show the kills as done: the spool held
receipts (step 5's `jq -e` line printed `true`) but none from the window,
and nothing else, such as the trigger, shows that the node served then. A
missing `kills.jsonl` means step 7 never ran.

```bash
jq -r --arg cluster "$CLUSTER" 'select(.body.stream == $cluster and .body.payload.selector.kind == "transaction") | .body.payload.selector | [.tenant, .value] | @tsv' "${EVIDENCE_DIR:?}/kills.jsonl" | sort -u > "${EVIDENCE_DIR:?}/killed.tsv"
tr -d '\r' < "${EVIDENCE_DIR:?}/kill-list.tsv" | awk 'NF' | sort -u | comm -23 - "${EVIDENCE_DIR:?}/killed.tsv" | grep ''; [ "${PIPESTATUS[*]}" = "0 0 0 0 1" ] && [ -f "$EVIDENCE_DIR/kills.jsonl" ] && echo true
jq -c -s --arg cluster "$CLUSTER" 'map(select(.body.stream == $cluster)) | max_by(.body.sequence) | {sequence: .body.sequence, hash}' "${EVIDENCE_DIR:?}/kills.jsonl" > "$EVIDENCE_DIR/last-kill.json"
tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
  --freshness-key "$FRESHNESS_KEY" --checkpoint "${EVIDENCE_DIR:?}/last-kill.json"
```

Then, on the same host, confirm that a watcher sees one of the kills. The
last line must say `revoked`; earlier lines may say `unavailable` while the
watcher catches up. The exit check can run more than once, so each watch is
saved under the time it ran:

```bash
read -r TENANT TXN < <(tr -d '\r' < "${EVIDENCE_DIR:?}/kill-list.tsv")
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
timeout 15 tatarusctl watch --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
  --freshness-key "$FRESHNESS_KEY" --tenant="${TENANT:?}" --kind transaction --value="${TXN:?}" > "$EVIDENCE_DIR/watch-$STAMP.jsonl"
tail -n 1 "$EVIDENCE_DIR/watch-$STAMP.jsonl"
```

Copy `killed.tsv`, `last-kill.json` and the `watch-` files to
`$EVIDENCE_DIR` in your own shell, and compare their sums on both hosts as
in step 10. Last, in your own shell, record the sums of every evidence file
again: what was written after step 11 recorded them, or after it ran early,
is not in that record.

```bash
(cd "${EVIDENCE_DIR:?}" && FILES=(*) && sha256sum -- "${FILES[@]}" > "sha256sums-$(date -u +%Y%m%dT%H%M%SZ).txt")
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
