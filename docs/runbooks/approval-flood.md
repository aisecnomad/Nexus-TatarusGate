# Approval flood

> **Today:** the approval-pressure alert and the queue it watches exist only
> as library code (`tatarus-approval`); no Approval Broker or Verifier runs,
> and no enforcement point reads the kill list
> ([Read this first](README.md#read-this-first)). Scaling the source to zero in
> step 6 is what stops it today.

## Trigger

The approval-pressure alert

The alert fires when a group's arrivals in the last hour exceed a fixed
ceiling (`group_hourly_arrival_band_max`), when too many tickets expire or are
shed, or when one source dominates a queue. It names the group
and the source agent and user (`ApprovalPressureAlert` in `tatarus-approval`),
but nothing raises it to a person yet. Until something does, start this
runbook when approvers report a flood of requests. Drill tickets can look like
a flood; check the requests are not a drill before acting (`OPS-Q15`).

## Owner

Security operations with the rota lead

Security operations is not yet a role in the specification's roles table
(`OPS-Q5`). The rota lead cannot be a requester on the group's routes.

## Target

Source identified and quarantined in 10 minutes

The clock starts at `PAGED_AT`: when the alert fired or, until something
raises it, when the approvers' report reached security operations. It stops
at the first of step 7's checks that found no pod running as the source and
was not followed by one that found one.

## What stops while it runs

The source agent's trees. Approvers are told to pause that queue

Other agents' trees keep running, on the same routes too, unless they share
the source's runtime: scaling it to zero stops every logical agent in it.
A pod under the source's service account can hold the source's identity,
whatever controller started it, so it is stopped too, unless every SPIRE
entry for the source names an image by digest and that pod runs none of
them (step 7).
Other approver groups keep working.

## Steps

1. Record when work starts. The target runs from `PAGED_AT`. Ask now for
   the grant on the SPIRE server that `spire` needs
   ([Before you run a command](README.md#before-you-run-a-command)): step 7
   reads the source's SPIRE entries with it, and without it counts every
   pod under the source's service account.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Manual: tell the approvers of the group to pause that queue: approve
   nothing from it until told, and leave its requests pending or deny them.
   A flood is how an attacker gets a tired approver to click through.

3. Not yet available: reading the source off the alert or the queue. No
   Approval Broker or queue view exists. Instead, identify the agent and the
   user that dominate the group's pending requests from the requests the
   approvers can see, and find the agent's Registry entry: its SPIFFE ID
   (`spiffe_id`) and its image digest (`image_digest`). A registered
   workload's SPIFFE ID has the form
   `spiffe://<trust domain>/ns/<namespace>/sa/<account>`: the namespace is
   the tenant, and the account is the source's service account. Set these
   variables from what you found. They start empty, so that no command below
   runs on an example value. The last line prints `consistent` only if the
   SPIFFE ID names that tenant and that account, fits in the 256 bytes the
   revocation authority accepts, the digest is 64 lowercase hex digits, and
   the cluster name is one the authority accepts. If the Registry entry has
   no `image_digest`, take the digest from the `imageID` of a pod of
   `SOURCE_DEPLOYMENT`, the 64 digits after `@sha256:`, and record that it
   did not come from the Registry: step 4's check then shows only that the
   values find the source's pods.

   ```bash
   export TENANT=                   # the source's namespace, such as acme
   export SOURCE_WORKLOAD=          # its SPIFFE ID, such as spiffe://acme.example/ns/acme/sa/agent
   export SOURCE_SERVICE_ACCOUNT=   # the service account that SPIFFE ID names, such as agent
   export SOURCE_DEPLOYMENT=        # the Kubernetes Deployment that runs it, such as agent
   export SOURCE_IMAGE_DIGEST=      # the image_digest of its Registry entry: 64 hex digits
   export KUBE_CONTEXT=             # the kubectl context of the cluster it runs in
   export CLUSTER=                  # the --cluster that cluster's revocation authority serves, from your record of the authorities
   export SPIRE_CONTEXT=            # the kubectl context of the SPIRE server that issues SVIDs in that cluster; often KUBE_CONTEXT
   spire() { timeout 60 kubectl exec --context "${SPIRE_CONTEXT:?}" --namespace "${SPIRE_NAMESPACE:?}" "${SPIRE_POD:?}" --container spire-server -- /opt/spire/bin/spire-server "$@"; }
   [[ ${SOURCE_WORKLOAD:?} =~ ^spiffe://[a-z0-9._-]+/ns/"${TENANT:?}"/sa/"${SOURCE_SERVICE_ACCOUNT:?}"$ && ${#SOURCE_WORKLOAD} -le 256 && ${SOURCE_IMAGE_DIGEST:?} =~ ^[0-9a-f]{64}$ && ${CLUSTER:?} =~ ^[A-Za-z0-9._:/-]{1,256}$ ]] \
     && echo consistent || echo 'not consistent: check the values against the Registry entry'
   ```

   Manual: a second person checks the values against the requests and the
   Registry entry, in this shell, before step 4, because every later step
   acts on them. They also check that `CLUSTER` is the `--cluster` that the
   `tatarusctl serve` of `KUBE_CONTEXT`'s cluster runs with, from the
   deployment's record of its authorities, and that `SPIRE_CONTEXT` reaches
   the SPIRE server that issues SVIDs in that cluster: the consistency line
   cannot tell one cluster's name from another's. Each `kubectl` command
   below names `KUBE_CONTEXT`, so it acts on that cluster alone. The index's
   `spire` does not: it runs in your current context, so the block defines
   it again with `SPIRE_CONTEXT`, because step 7 counts fewer pods on the
   word of the entries it reads, and entries read from another cluster's
   SPIRE server would hide pods that still run as the source. If you changed
   the index's `spire` for your deployment, make the same change to this
   one. With `SPIRE_CONTEXT` empty, `spire` fails, and step 7 then counts
   every pod. `CLUSTER` names the revocation authority of that same cluster.
   No global revocation tier runs, so each cluster's
   authority keeps its own list, and a kill reaches only the cluster whose
   authority wrote it
   ([Across clusters](../spec/architecture.md#across-clusters)). If the
   source runs in more than one cluster, run steps 3 to 10 for each, in an
   `EVIDENCE_DIR` of its own with the same `PAGED_AT`, as for another
   runbook.

4. Keep the evidence before anything stops. Save the Deployment's
   definition, so it can be restored after review, and the pods that run
   under the source's service account with their logs, including the last
   log of a container that restarted: scaling to zero deletes the pods, and
   their logs go with them. The pods are listed by the service account the
   SPIFFE ID names, so a pod of another controller is listed too. The block
   must print `saved` and then `true`. `not saved` means the definition could
   not be read: run the block again, or have someone who can read
   Deployments in that namespace run it, because step 6 does not scale
   without it. `false` means no pod listed runs the source's image: a value
   from step 3 is wrong, or the source already runs no pod. The logs are
   fetched all at once, each for at most 20 seconds, so that many pods or a
   slow API server cannot hold up step 6 for long. A log cut short or not
   fetched prints `log incomplete` and its pod; what it missed goes with the
   pod at step 6 unless the block is run again first. Running the block
   again keeps the first copy of the definition, which holds the replica
   count to restore, and writes new pod and log files beside the first.

   ```bash
   STAMP=$(date -u +%Y%m%dT%H%M%SZ)
   SAVED="$EVIDENCE_DIR/deployment.${TENANT:?}.${SOURCE_DEPLOYMENT:?}.json"
   [ -s "$SAVED" ] || kubectl get deployment "$SOURCE_DEPLOYMENT" --context "${KUBE_CONTEXT:?}" --namespace "$TENANT" --output json > "$SAVED"
   [ -s "$SAVED" ] && echo saved || echo 'not saved'
   LISTED="$EVIDENCE_DIR/source-pods.$STAMP.json"
   kubectl get pods --context "$KUBE_CONTEXT" --namespace "$TENANT" --field-selector "spec.serviceAccountName=${SOURCE_SERVICE_ACCOUNT:?}" --output json > "$LISTED"
   jq -e --arg digest "${SOURCE_IMAGE_DIGEST:?}" 'any(.items[].status | (.containerStatuses // []) + (.initContainerStatuses // []) | .[]; (.imageID // "") | endswith("@sha256:" + $digest))' "$LISTED"
   (
     for POD in $(jq -r '.items[].metadata.name' "$LISTED"); do
       timeout 20 kubectl logs "$POD" --context "$KUBE_CONTEXT" --namespace "$TENANT" --all-containers --prefix --timestamps > "$EVIDENCE_DIR/source-logs.$POD.$STAMP.txt" \
         || echo "log incomplete: $POD" &
     done
     for RESTARTED in $(jq -r '.items[] | .metadata.name as $pod | .status.containerStatuses[]? | select(.restartCount > 0) | "\($pod)/\(.name)"' "$LISTED"); do
       timeout 20 kubectl logs "${RESTARTED%/*}" --context "$KUBE_CONTEXT" --namespace "$TENANT" --container "${RESTARTED#*/}" --previous --timestamps > "$EVIDENCE_DIR/source-logs.${RESTARTED/\//.}.previous.$STAMP.txt" \
         || echo "log incomplete: $RESTARTED, previous" &
     done
     wait
   )
   ```

   Scaling also deletes what is only in the pods' memory and files. If the
   source may have been taken over, for example by injected instructions,
   rather than misconfigured, that may be the only copy of what steered it.
   Security operations decide before step 6 whether to keep one for
   examination, and record the decision. Keeping one is their own
   procedure, outside this runbook, and they run it: step 3 of
   [Suspected compromise of an enforcement point](suspected-compromise-of-an-enforcement-point.md)
   shows what isolating a pod takes, but it does not fit a source's pod as
   written, because it needs that runbook's own variables and records,
   cordons a node that other tenants' pods share, and removes at once a pod
   whose SVID comes from an entry it shares, as a source's usually does. A
   deny policy alone does not isolate a pod that another policy allows. A
   pod that is kept still runs under the source's service account, so step
   7 counts it as running, and the exit check cannot pass, until security
   operations have captured what they need and removed it. The 10-minute
   target is then not met: record the decision, who made it, what was put
   in place to isolate the pod and when each part was removed, so that the
   namespace and the node are left as they were.

5. Manual: hold the Deployment at zero before step 6 scales it, if something
   else sets its replica count, or the scale will not last. A GitOps
   controller with automated sync, such as Argo CD with self-heal or Flux,
   puts back the count in the repository it syncs from, and an event
   autoscaler such as KEDA scales the Deployment up again when its trigger
   fires. The namespace's owner, or whoever runs that controller, holds it:
   commit `replicas: 0` to that repository or suspend the application's
   sync, and pause a KEDA ScaledObject at zero (its
   `autoscaling.keda.sh/paused-replicas: "0"` annotation, in KEDA versions
   that have it). Suspending an application's sync also holds back every
   other change to that application until step 12 undoes it. A
   HorizontalPodAutoscaler does not scale a Deployment up from zero unless
   its `minReplicas` is 0, which only a feature gate allows; hold such a one
   too. Record what was held and by whom, so that the restore undoes it. If
   nobody can hold it within the target, scale anyway, and repeat steps 6
   and 7 every sync or polling interval until someone does.

6. Stop the source at the platform, because no enforcement point reads a
   kill yet. Scaling to zero is one of the moves the specification allows
   without the controller. If the source is a logical agent in a shared
   runtime, this stops every logical agent in that runtime: check the
   Registry entry for how many before you run it. The block scales only once
   step 4 has saved the definition, and otherwise prints `not scaled`.

   ```bash
   [ -s "$EVIDENCE_DIR/deployment.${TENANT:?}.${SOURCE_DEPLOYMENT:?}.json" ] \
     && kubectl scale deployment "$SOURCE_DEPLOYMENT" --context "${KUBE_CONTEXT:?}" --namespace "$TENANT" --replicas=0 \
     || echo 'not scaled: step 4 has not saved the definition, or the scale failed'
   ```

7. Check that no pod runs as the source, and record the result with the time
   in `source-checks.txt`: `stopped`, or `running` and the pods left. A pod
   runs as the source if it runs under the source's service account and can
   get its SVID. The specification has the source's SPIRE registration name
   its image digest, so that a pod running another image gets none
   ([Admission](../spec/architecture.md#admission)), but nothing applies the
   Registry's registrations yet: the entries in place are made by your
   deployment and need not name an image. So the block saves the live SPIRE
   entries for the source's SPIFFE ID. If every entry names an image by
   digest, it counts a pod only if one of its containers runs one of those
   images or has not yet reported its image. Otherwise, or when the `spire`
   line fails, it counts every pod under the service account. It looks only
   in the source's namespace, so it also prints a line for each entry that
   does not select by both that namespace and that service account: such an
   entry, one that selects by a label alone for example, gives the SVID to
   pods elsewhere too. For each one, find the pods its selectors match and
   stop them as below, or have the SPIRE administrators delete the entry,
   which the specification also allows, and record it for step 12. A
   terminating pod counts until its containers stop. A
   pod that has finished, such as an evicted one or a completed Job's, does
   not: it runs nothing. Run the block until it prints `stopped`, and again
   one sync or polling interval after step 5's hold. `not checked` means
   `kubectl` or `jq` failed, and nothing was recorded.

   ```bash
   NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
   STAMP=$(date -u +%Y%m%dT%H%M%SZ)
   ENTRIES="$EVIDENCE_DIR/source-entries.$STAMP.json"
   LISTED="$EVIDENCE_DIR/check-pods.$STAMP.json"
   spire entry show -spiffeID "${SOURCE_WORKLOAD:?}" -output json > "$ENTRIES"
   kubectl get pods --context "${KUBE_CONTEXT:?}" --namespace "${TENANT:?}" --output json \
     --field-selector "spec.serviceAccountName=${SOURCE_SERVICE_ACCOUNT:?},status.phase!=Succeeded,status.phase!=Failed" > "$LISTED" \
     && jq -r --slurpfile entries "$ENTRIES" --arg now "$NOW" '([$entries[].entries[]?] | if . == [] then null else map([.selectors[]? | select(.type == "k8s") | .value | capture("^container-image:.*@sha256:(?<d>[0-9a-f]{64})$").d]) | if any(.[]; . == []) then null else add end end) as $digests | [.items[] | select($digests == null or ([.status | (.containerStatuses // []) + (.initContainerStatuses // []) + (.ephemeralContainerStatuses // []) | .[]] | . == [] or any(.[]; (.imageID // "") == "" or any((.image // ""), (.imageID // ""); . as $i | any($digests[]; . as $d | $i | endswith("@sha256:" + $d)))))) | .metadata.name] | if . == [] then "stopped \($now)" else "running \($now) \(join(" "))" end' "$LISTED" >> "$EVIDENCE_DIR/source-checks.txt" \
     && tail -n 1 "$EVIDENCE_DIR/source-checks.txt" \
     || echo "not checked $NOW"
   jq -r --arg ns "ns:$TENANT" --arg sa "sa:$SOURCE_SERVICE_ACCOUNT" '.entries[]? | [.selectors[]? | select(.type == "k8s") | .value] as $v | select(($v | index($ns)) == null or ($v | index($sa)) == null) | "entry \(.id) does not select by this namespace and service account: pods elsewhere may run as the source"' "$ENTRIES"
   ```

   A pod left that belongs to another controller runs as the source too. Its
   `ownerReferences`, in the `check-pods` file the block saved, name that
   controller; a ReplicaSet's own owner is a Deployment. Run step 4's block
   again first, so that the logs of that controller's pods are kept, and
   have step 5's hold put on the controller too, or whatever scales it will
   scale it back. Then stop it with the namespace's owner, with the block
   below: it saves the controller's definition, lists it in
   `other-controllers.txt` for step 12, and only then scales it to zero. A
   pod with no `ownerReferences` has no controller: once step 4's block has
   run again, the namespace's owner deletes it, and records its name and
   the time. A source that no Deployment runs, for which steps 4
   and 6 print `not saved` and `not scaled`, is stopped the same way. A
   controller with no replica count, such as a DaemonSet or a CronJob, prints
   `not scaled`.

   ```bash
   export OTHER_CONTROLLER=   # the controller as kubectl names it, such as statefulset/agent-batch
   SAVED="$EVIDENCE_DIR/controller.${TENANT:?}.${OTHER_CONTROLLER//\//.}.json"
   [ -s "$SAVED" ] || kubectl get "${OTHER_CONTROLLER:?}" --context "${KUBE_CONTEXT:?}" --namespace "$TENANT" --output json > "$SAVED"
   [ -s "$SAVED" ] && printf '%s\n' "$OTHER_CONTROLLER" >> "$EVIDENCE_DIR/other-controllers.txt" \
     && kubectl scale "$OTHER_CONTROLLER" --context "$KUBE_CONTEXT" --namespace "$TENANT" --replicas=0 \
     || echo 'not scaled: its definition was not saved, or it has no replica count'
   ```

   Manual: for a controller that printed `not scaled` with its definition
   saved, the namespace's owner stops it another way, such as suspending a
   CronJob and stopping its Jobs, and records how, so that step 12 can undo
   it. Then run the check above again.

8. Not yet available: voiding the source's pending tickets and suspending its
   trees in the approval queue (`ThroughputGovernor` in `tatarus-approval` has
   no service to run in). Instead, the approvers deny the source's pending
   requests, which the pause in step 2 already holds.

9. Manual: decide whether to kill the source's workload as well. Steps 5 to
   7 stop it in a way that can be undone after review, and a runbook whose
   action must be undone later does not use a kill
   ([Security considerations](README.md#security-considerations)), so the
   default is no kill. Kill only if the source must stay stopped until two
   people lift the kill, for example because it is retired or found
   malicious: no command lifts a kill, and once enforcement reads the list, a
   Deployment restored under this SPIFFE ID will be refused. The workload
   kill stops every logical agent in that runtime. A kill of one logical
   agent's label stops only that label's trees and is advisory, because the
   label is the runtime's word. The owner of the source's namespace may
   decide a kill inside it; anyone else needs a second person or the
   incident commander ([Who may kill](../spec/architecture.md#who-may-kill)).
   Security operations and the rota lead together are two people. Either
   way, write the decision, the names of those who decided and the time to
   `$EVIDENCE_DIR/kill-decision.txt`. If the decision is to kill, add its
   selector to that file from the values the second person checked in step
   3, in the shell where they were set. The line names the cluster as well,
   because a kill reaches only the cluster whose authority wrote it (step 3).
   If the kill must also reach a cluster the source does not run in today,
   the deciders say so, and steps 3, 9 and 10 run for that cluster too, in
   an `EVIDENCE_DIR` of its own.

   ```bash
   printf 'selector\t%s\t%s\tworkload\t%s\n' "${CLUSTER:?}" "${TENANT:?}" "${SOURCE_WORKLOAD:?}" >> "$EVIDENCE_DIR/kill-decision.txt"
   ```

   Only the last selector line in the file counts. If the decision changes,
   write the new decision with the names and the time, and run the block
   again with the new values. If a decision to kill is withdrawn, write that
   with the names and the time, and add a selector line that matches no
   kill, so that step 10 kills nothing. If step 10 has already run, its
   kill stands, because no command lifts one: copy its line from
   `kills.jsonl` into the incident record beside the decision it was made
   under, for the two people who will lift it once a lift exists.

   ```bash
   printf 'selector\twithdrawn\n' >> "$EVIDENCE_DIR/kill-decision.txt"
   ```

10. Only if step 9 decided to kill: kill the source's workload, on the
    authority's host. Set `EVIDENCE_DIR` there to a directory of the same
    name, create it, and copy `paged-at` and `kill-decision.txt` into it
    ([Before you run a command](README.md#before-you-run-a-command)). Set the
    selector in that shell, where a second person checks it against the
    last selector line of `kill-decision.txt` just before the kill. The
    block kills only if `CLUSTER`, which this host's setup set to the cluster
    its authority serves, and both values match that line exactly. So a
    value typed again on this host cannot differ from the one decided, and a
    kill decided for one cluster is not sent to another cluster's authority;
    the authority also refuses a `--cluster` that is not its own. The kill
    prints its signed record, which is kept.

    ```bash
    export TENANT=            # the tenant on the last selector line of kill-decision.txt
    export SOURCE_WORKLOAD=   # the SPIFFE ID on that line
    [ "$(grep $'^selector\t' "$EVIDENCE_DIR/kill-decision.txt" | tail -n 1)" = "$(printf 'selector\t%s\t%s\tworkload\t%s' "$CLUSTER" "$TENANT" "$SOURCE_WORKLOAD")" ] \
      && tatarusctl kill --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
        --tenant="${TENANT:?}" --kind workload --value="${SOURCE_WORKLOAD:?}" \
        --owner="$OPERATOR" --reason-code approval-flood \
        >> "$EVIDENCE_DIR/kills.jsonl" \
      || echo 'not killed: the cluster or the selector is not the last one kill-decision.txt records, or the kill failed'
    ```

    Then save the verified revocation head, and store a copy away from the
    authority's host. The journal must still hold the cluster's last
    retained head (`REVOCATION_CHECKPOINT`), so a journal that lost kills it
    held before cannot pass.

    ```bash
    tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
      --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
      --checkpoint "$REVOCATION_CHECKPOINT" > "$EVIDENCE_DIR/revocation-head.json"
    ```

11. Manual: once step 7 still prints `stopped` one sync or polling interval
    after the hold, and the source's requests are denied, tell the approvers
    they can resume the queue, and record the time.

12. Manual: after review, if `kill-decision.txt` records no kill, decide
    whether the source returns. Two people agree, one of them from security
    operations, and both names are recorded. Then undo step 5's hold, and
    scale the Deployment back to `.spec.replicas` in the definition step 4
    saved. Restore each controller in `other-controllers.txt` the same way,
    from the definition step 7 saved, and undo what stopped any that had no
    replica count. A source whose workload was killed does not return under
    that SPIFFE ID: once enforcement reads the list, it would be refused.

## Exit check

No pod runs as the source and nothing scaled it back, the decision on a
kill is recorded, and the approvers have been told. From where you run
`kubectl`, run step 7's check one sync or polling interval after the hold,
then the lines below. The Deployment asks for no replica, and so does each
controller in `other-controllers.txt`, if step 7 stopped any, where a blank
value means the controller has no replica count, and step 7's check shows
whether it stopped; for a source
that no Deployment runs, the first line prints `NotFound` and the second
shows its controller. The third line prints `stopped since` and the time
the stop that lasted began (the first `stopped` after the last `running`),
or `not stopped`, and the decision is there to read:

```bash
kubectl get deployment "${SOURCE_DEPLOYMENT:?}" --context "${KUBE_CONTEXT:?}" --namespace "${TENANT:?}" --output jsonpath='{.spec.replicas}{"\n"}'   # 0
[ ! -e "$EVIDENCE_DIR/other-controllers.txt" ] || sort -u "$EVIDENCE_DIR/other-controllers.txt" | while read -r C; do printf '%s ' "$C"; kubectl get "$C" --context "$KUBE_CONTEXT" --namespace "$TENANT" --output jsonpath='{.spec.replicas}{"\n"}'; done   # each 0
awk '$1 == "running" { at = "" } $1 == "stopped" && at == "" { at = $2 } END { print (at == "" ? "not stopped" : "stopped since " at) }' "$EVIDENCE_DIR/source-checks.txt"
cat "$EVIDENCE_DIR/kill-decision.txt"
```

If the last selector line of `kill-decision.txt` names a kill, check it on the
authority's host, in the shell where step 10 set the selector. A kill that
step 10 wrote under an earlier line, since changed or withdrawn, is not
checked here: it stands, and step 9 has it recorded. A tenant kill makes the
watch say `revoked` for every workload of its tenant, so the watch alone does
not show that this kill was written. The first test fails unless `CLUSTER` and
the selector are those on the last selector line of `kill-decision.txt`, the
`jq` command fails with `no kill record for this selector` unless
`kills.jsonl` holds a record from this cluster's authority for exactly this
tenant, kind and value, and `revocation-checkpoint --checkpoint` refuses
unless the journal holds that record at its sequence. The watch runs only
after all three pass, and its last line must say `revoked`. If any of them
failed, the last line prints `not verified` instead:

```bash
WATCH="$EVIDENCE_DIR/watch.$(date -u +%Y%m%dT%H%M%SZ).jsonl"
[ "$(grep $'^selector\t' "$EVIDENCE_DIR/kill-decision.txt" | tail -n 1)" = "$(printf 'selector\t%s\t%s\tworkload\t%s' "$CLUSTER" "$TENANT" "$SOURCE_WORKLOAD")" ] \
  && jq -c -s --arg cluster "$CLUSTER" --arg tenant "${TENANT:?}" --arg value "${SOURCE_WORKLOAD:?}" \
  'map(select(.body.stream == $cluster and .body.payload.selector == {tenant: $tenant, kind: "workload", value: $value})) | if length == 0 then error("no kill record for this selector") else max_by(.body.sequence) | {sequence: .body.sequence, hash} end' \
  "$EVIDENCE_DIR/kills.jsonl" > "$EVIDENCE_DIR/source-kill.json" \
  && tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
    --freshness-key "$FRESHNESS_KEY" --checkpoint "$EVIDENCE_DIR/source-kill.json" \
  && timeout 15 tatarusctl watch --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
    --freshness-key "$FRESHNESS_KEY" --tenant="$TENANT" --kind workload --value="$SOURCE_WORKLOAD" > "$WATCH"
[ -s "$WATCH" ] && tail -n 1 "$WATCH" || echo 'not verified: the selector, the kill record, the checkpoint or the watch failed; read the errors above'
```

The measured time runs from `paged-at` to the time after `stopped since`:
the target is 10 minutes. If the source ran in more than one cluster, run
this exit check in each cluster's `EVIDENCE_DIR`: each must pass, and the
measured time runs to the latest `stopped since` among them. For a cluster
where only steps 3, 9 and 10 ran, check the kill alone.

## Drill record

Unconfirmed: no drill has run. The approval flood drill, quarterly
([Drills](../deployment.md#drills)), proves the rate limits, the lanes and the
pressure alert. Record each run below (`OPS-046`); a miss changes the steps or
the target (`OPS-047`).

| Date | Where | Run by | Source stopped after | Target met | Record |
|---|---|---|---|---|---|
