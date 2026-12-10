# Clock fault

> **Today:** no node reports its skew yet, and no enforcement point runs that
> could mark itself stale ([Read this first](README.md#read-this-first)). A
> watcher shows the fault: `tatarusctl watch` refuses a heartbeat whose
> signed time is more than 500 ms from the host's clock, which step 2 uses.

## Trigger

A node reports skew above 500 ms

The node compares its clock with the time in the revocation service's signed
heartbeat. Past 500 ms it marks itself stale. On a host with `tatarusctl` and
a watcher configuration, the same check shows as `heartbeat clock skew` on
the watcher's error output. The check cannot tell which clock is wrong: a
host whose clock agrees with an authenticated time source, or several hosts
reporting at once, point at the authority's clock or the path to it. Step 3
decides which before anything is drained.

## Owner

Platform on-call

The platform on-call cannot be a key custodian.

## Target

Node drained in 5 minutes

From the page (`PAGED_AT`) until no enforcement point serves from the host.

## What stops while it runs

That node, which is already stale

The node already refuses what a stale node refuses, before anyone acts.
Taking its enforcement points off the host cuts the streams still open on
them when their grace period ends, before the retryable reset that a node's
own 10-minute drain would send, and the MCP calls in flight on them are
lost; their clients reconnect to healthy nodes. Draining the host also moves
every other pod on it. Step 1 lists them, and a host that runs the
revocation authority, a database primary or another single instance is
raised with the incident commander before it is drained. No other node
stops.

## Steps

1. Set the variables for this incident, on top of those in
   [Before you run a command](README.md#before-you-run-a-command). Take the
   host from the pod whose node reported, as the Kubernetes API records it,
   not from the alert's text. Then cordon the host: no new pod lands there,
   and nothing moves yet. A command that acts on the host stops, rather than
   act on every pod that has no host, if `K8S_NODE` or `EP_SELECTOR` is
   empty.

   ```bash
   export EP_POD=gateway-7d9f8-abcde                  # the enforcement point whose node reported the skew
   export EP_NAMESPACE=tatarusgate-system             # the namespace it runs in
   export EP_SELECTOR=app.kubernetes.io/name=tatarusgate-gateway   # the label every enforcement point's pod carries
   export K8S_NODE=$(kubectl get pod "$EP_POD" --namespace "$EP_NAMESPACE" --output jsonpath='{.spec.nodeName}')
   echo "$EP_NAMESPACE/$EP_POD runs on ${K8S_NODE:?no host found for the pod}" | tee "$EVIDENCE_DIR/host"
   kubectl cordon "${K8S_NODE:?}"
   kubectl get pods --all-namespaces --field-selector "spec.nodeName=${K8S_NODE:?}" --output wide > "$EVIDENCE_DIR/pods-before.txt"
   ```

   Manual: read `pods-before.txt`. If the host runs the revocation
   authority, a database primary or another workload with a single
   instance, tell the incident commander before step 5, which moves it too.

2. Confirm the skew from the host itself. The probe measures the clock of
   the host it runs on, so it must run there, and `watch --network-config`
   runs only in a pod whose SVID the authority's reader policy admits
   ([Before you run a command](README.md#before-you-run-a-command)). Find
   the registered watcher on the host:

   ```bash
   export WATCHER_NAMESPACE=tatarus-watch             # where your registered watchers run, one per host
   export WATCHER_POD=$(kubectl get pods --namespace "$WATCHER_NAMESPACE" --field-selector "spec.nodeName=${K8S_NODE:?},status.phase=Running" --output custom-columns=NAME:.metadata.name --no-headers | head -n 1)
   echo "watcher on $K8S_NODE: ${WATCHER_POD:-none}"
   ```

   If there is none, no probe is possible here: step 3's check of the
   host's time source decides alone, and step 7 cannot return the host to
   service until a watcher runs on it. Otherwise open a shell in the watcher
   (`kubectl exec -it --namespace "$WATCHER_NAMESPACE" "$WATCHER_POD" --
   sh`) and run the probe there. Its image needs a shell, `timeout`, `grep`
   and `tar`. The paths and the cluster are those the watcher's image and
   configuration use. Each run keeps its own files, named by the host's
   clock, the one under suspicion; `last-run` holds the verdict of the run
   made last, whatever the clock says.

   ```bash
   export WATCH_CONFIG=/etc/tatarus/watcher.json CLUSTER=cluster-a
   export AUTHORITY_KEY=/etc/tatarus/revocation.pub FRESHNESS_KEY=/etc/tatarus/freshness.pub
   mkdir -p /tmp/clock-probe && PROBE="/tmp/clock-probe/$(date -u +%Y%m%dT%H%M%SZ)"
   timeout 15 tatarusctl watch --network-config "$WATCH_CONFIG" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
     --tenant=tatarus-drill --kind transaction --value=clock-probe \
     > "$PROBE.jsonl" 2> "$PROBE.err"; rc=$?
   if [ "$rc" -eq 124 ] && tail -n 1 "$PROBE.jsonl" | grep -q '"status":"clear"' \
     && ! grep -q 'heartbeat clock skew' "$PROBE.err"; then echo CLOCK-OK; else echo "NOT SHOWN GOOD (exit $rc)"; fi \
     | tee "$PROBE.verdict" /tmp/clock-probe/last-run
   ```

   The tenant `tatarus-drill` is one no one kills: the probe reads only
   freshness. Back in your own shell, copy the probe's files into a new
   directory named by your own machine's clock:

   ```bash
   COPY="$EVIDENCE_DIR/clock-probe-$(date -u +%Y%m%dT%H%M%SZ)"
   kubectl cp "$WATCHER_NAMESPACE/$WATCHER_POD:/tmp/clock-probe" "$COPY" && cat "$COPY/last-run"
   ```

   `CLOCK-OK` means the watcher accepted a heartbeat and refused none: the
   host's clock is within 500 ms of the time the authority signed. Anything
   else shows nothing good. A refusal (`heartbeat clock skew` in the `.err`
   file) means a signed heartbeat reached the host more than 500 ms from the
   time it carries. A watcher that reaches no authority refuses nothing
   either, and stays `unavailable`; its errors are in the `.err` file. A
   clock off by more than an SVID's lifetime fails sooner: the watcher stops
   at once with an exit status other than 124, with `the leaf certificate
   has already expired` or `the leaf certificate is not valid yet`, and
   prints no status.

3. Manual: decide whose clock is wrong before anything is drained. A
   heartbeat that arrives more than 500 ms late is refused just as one read
   against a wrong clock is, and a wrong clock on the authority's host shows
   on every watcher at once. On the host, through your node access, ask its
   time service: with chrony, `chronyc tracking` shows the offset from its
   time source and `chronyc authdata` whether NTS (RFC 8915) authenticates
   that source. Save both in `$EVIDENCE_DIR`. If the host agrees with an
   authenticated source, or several hosts report skew at once, the fault is
   the authority's clock or the path to it: tell the incident commander,
   uncordon the host, and do not drain it or any other host for it.
   Otherwise the fault is the host's clock, and the next steps apply. If
   your node access was `kubectl debug node/...`, delete its pod once the
   report is saved: no controller owns it, so step 5's drain refuses the
   host while it is there.

4. Not yet available: knowing that each enforcement point's receipt spool on
   the host has drained to the Audit Ledger, which is not built. A spool on
   a volume that goes with its pod, such as `emptyDir`, is deleted when
   step 5 removes the pod. Instead, copy each spool off first, to a file of
   its own, with the time of the copy beside it. This host is not suspect,
   so `kubectl cp` from the pod will do where the container has `tar`; add
   `-c` and the container's name if the spool is not in the pod's default
   container. Where the container has no `tar`, copy the file from the
   host's side of the volume, as step 4 of
   [Suspected compromise of an enforcement point](suspected-compromise-of-an-enforcement-point.md)
   describes. Receipts a node writes after its copy are lost when its pod
   goes. The copies take time the 5-minute target does not allow for, but
   the node already refuses what a stale node refuses: a late drain costs
   less than a lost spool, so record the miss rather than skip a copy.

   ```bash
   export SPOOL_PATH=/var/lib/tatarus/receipts.spool  # where an enforcement point writes its receipts, in its container
   kubectl get pods --all-namespaces --selector "${EP_SELECTOR:?}" --field-selector "spec.nodeName=${K8S_NODE:?}" \
     --output jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}' > "$EVIDENCE_DIR/enforcement-points.txt"
   while read -r NS POD <&3; do
     kubectl cp "$NS/$POD:$SPOOL_PATH" "$EVIDENCE_DIR/receipts-$NS-$POD.spool.copy" \
       && date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/receipts-$NS-$POD.copied-at" \
       || echo "NOT COPIED: $NS/$POD"
   done 3< "$EVIDENCE_DIR/enforcement-points.txt"
   ```

5. Take the enforcement points off the host, then drain the rest. Deleting a
   pod is not an eviction, so the enforcement points' disruption budget does
   not hold it back: that is deliberate, because these pods already refuse
   what a stale node refuses. Each replacement starts on another host,
   because this one is cordoned. The grace period is what is left of the 5
   minutes after the page, less 30 seconds, and never under 10 seconds; a
   node's own graceful drain takes up to 10 minutes, which would miss the
   target. Streams still open when it ends are cut. The `delete` returns
   once the pods are gone. The rest of the host then drains with each pod's
   own grace period, since the target does not depend on it.

   ```bash
   LEFT=$(( $(date -u -d "$(cat "$EVIDENCE_DIR/paged-at")" +%s) + 300 - $(date -u +%s) ))
   GRACE=$(( LEFT > 40 ? LEFT - 30 : 10 ))
   kubectl delete pods --all-namespaces --selector "${EP_SELECTOR:?}" --field-selector "spec.nodeName=${K8S_NODE:?}" --grace-period="$GRACE" --timeout="$(( GRACE + 30 ))s"
   kubectl drain "${K8S_NODE:?}" --ignore-daemonsets --delete-emptydir-data --timeout=15m
   ```

   If the drain stops on a disruption budget or on its timeout, the target
   is still met once no enforcement point is left on the host (the exit
   check). Leave the other workloads to their owners rather than force
   them: `--force` deletes pods that no controller recreates, and
   `--disable-eviction` deletes past every budget. If an enforcement point's
   pod stays `Terminating` because the host's kubelet does not answer (a
   wrong clock can break its TLS to the API server), `kubectl delete pod
   --force --grace-period=0` takes it out of the API and out of every
   Service: no new traffic is routed to it, though its container may run
   until the kubelet returns. Record that, and tell the incident commander.

6. Verify each spool copy against its node's enrolled key, as the
   compromise runbook does: once per line of `enforcement-points.txt`. The
   copy made by `install` is owned by you and writable by no one else,
   which `tatarusctl` requires. This can wait until the host is drained.

   ```bash
   export NS=tatarusgate-system POD=gateway-7d9f8-abcde   # one line of enforcement-points.txt
   export NODE_ID=gateway-7d9f8-abcde                     # the node name its receipts are signed under
   export NODE_RECEIPT_KEY=/etc/tatarus/nodes/gateway-7d9f8-abcde.pub   # its enrolled receipt key, from your own record
   SPOOL="$EVIDENCE_DIR/receipts-$NS-$POD.spool"
   install -m 0600 "$SPOOL.copy" "$SPOOL"
   tatarusctl receipt-verify --spool "$SPOOL" --node "$NODE_ID" --key "$NODE_RECEIPT_KEY" > "$SPOOL.head.json"
   ```

   A copy taken while the node was writing can end partway through a
   record, and `receipt-verify` then says `incomplete journal record`.
   Verify the copy without that last, partial line, and record that one
   record was cut. The first command removes only bytes after the last
   newline, and does nothing to a copy that ends in one.

   ```bash
   [ -n "$(tail -c 1 "$SPOOL.copy")" ] && head -c -"$(tail -n 1 "$SPOOL.copy" | wc -c)" "$SPOOL.copy" > "$SPOOL"
   tatarusctl receipt-verify --spool "$SPOOL" --node "$NODE_ID" --key "$NODE_RECEIPT_KEY" > "$SPOOL.head.json"
   ```

   If it says `wrong record domain or stream`, the node name is wrong. Any
   other refusal means the copy does not verify: keep both files, record
   it, and tell security operations, since a spool on a host that is not
   suspect should verify.

7. Manual: fix the host's time source (NTS, RFC 8915), or the network path
   if step 3 found the delay there. A watcher run by a DaemonSet stays on
   the host through the drain: run step 2's probe again in a new shell in
   it, until it shows `CLOCK-OK`. Save the time service's report again,
   showing a small offset from an authenticated source. Only then return
   the host to service. The command below copies the probe's files again
   and uncordons the host only if the probe's last run passed. A host with
   no watcher cannot pass it: run a watcher there, or keep the host
   cordoned.

   ```bash
   COPY="$EVIDENCE_DIR/clock-probe-$(date -u +%Y%m%dT%H%M%SZ)"
   kubectl cp "$WATCHER_NAMESPACE/$WATCHER_POD:/tmp/clock-probe" "$COPY" \
     && grep -qx CLOCK-OK "$COPY/last-run" && kubectl uncordon "${K8S_NODE:?}"
   ```

## Exit check

Within 5 minutes of `PAGED_AT`, no enforcement point runs on the host: the
first command lists no pod. The second records what is left, which should
be only DaemonSet pods and static pods (owner `Node`), none of them being
deleted.

```bash
kubectl get pods --all-namespaces --selector "${EP_SELECTOR:?}" --field-selector "spec.nodeName=${K8S_NODE:?}" --output name
kubectl get pods --all-namespaces --field-selector "spec.nodeName=${K8S_NODE:?},status.phase=Running" \
  --output custom-columns='NAMESPACE:.metadata.namespace,NAME:.metadata.name,OWNER:.metadata.ownerReferences[0].kind,DELETING:.metadata.deletionTimestamp' \
  | tee "$EVIDENCE_DIR/drained-$(date -u +%H%M%SZ).txt"
```

Before the host is uncordoned, the probe's last run shows `CLOCK-OK`, and
the saved report of the host's time service shows an authenticated source.

## Drill record

Unconfirmed: no drill has run. No drill in the schedule
([Drills](../deployment.md#drills)) exercises this runbook, so its target
stays unconfirmed until one does (`OPS-046`). Record each run below, timed
from `paged-at`; a miss changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Drained after | Target met | Record |
|---|---|---|---|---|---|
