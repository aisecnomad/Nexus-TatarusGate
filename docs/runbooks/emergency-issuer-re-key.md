# Emergency issuer re-key

> **Today:** no TatarusGate command takes part in an issuer re-key. The Token
> Service exists as a library (`tatarus-token-service`, which can rotate its
> working keys) with no service to run it in, nothing pushes a new key set
> over the revocation stream, and no kill names a key
> ([Read this first](README.md#read-this-first)). The steps say what each part
> must achieve and how to do it by hand until then.

## Trigger

Suspected exposure of a Token Service key

The Token Service holds two kinds of key, and the response differs. The
issuer key lives in the key manager and is re-keyed by this runbook. A
working signing key lives in one replica's memory for 12 hours; the
specification's response is to revoke its identifier on the revocation
stream, so that its tokens die within 60 seconds, which no command does yet.
Step 2 decides which one is exposed. A step marked for one kind of key
applies to that kind alone.

## Owner

Two key custodians and the incident commander

The incident commander cannot be the second signer on their own action, and
the key manager's quorum for administrative operations is three of five
custodians (`OPS-Q6`, `OPS-Q7`). Assemble the quorum the key manager
enforces.

## Target

1 hour

From the decision to re-key, which `PAGED_AT` holds in this runbook, until
every verifier accepts only the new key. For a working key alone, until no
verifier trusts that key.

## What stops while it runs

Every outstanding token dies within 60 seconds. Calls see brief 503s until workloads exchange again

Once a verifier no longer trusts the exposed key, it refuses at once every
token signed under it, including any an attacker minted. Tokens live 60
seconds, so every other token outstanding then expires within a minute.
Workloads then exchange for new tokens and their calls succeed again. A
verifier's refusal of a token is 401 `invalid_token`, not
503: the enforcement point answers 503 only when the token verifier is down
or late (gate 2 in `tatarus-pep`), as it can be while it restarts to load a
new key set. `OPS-057` expects 503 for the refusal; the code answers 401.

For the issuer key, steps 6 to 9 add the new key to every verifier before any
replica signs with it, and delete the exposed key only once every replica has
moved off it. The price is time: the exposed key stays trusted until step 9
removes it, so under this procedure the 60 seconds run from step 9, and both
changes to the verifiers count against the 1-hour target. The restarts cost
more than a pause. In the library, a replica keeps its delegation trees in
memory, and for an exchange or a renewal it accepts only tokens it minted
itself, so a restart ends the trees that replica held, unless your
deployment keeps them elsewhere, and their workloads start new trees. Step 8
restarts every replica, and step 9 does it again. If the incident commander
judges that the exposed key must go sooner, for example because the key
manager's log shows a certificate that no replica asked for (step 10), they
can restart the replicas with a key set that holds only the new key and then
change every other verifier once. Calls through each verifier are then
refused from the restarts until that verifier changes.

## Steps

1. Record when work starts, and who is present, after setting the variables
   in [Before you run a command](README.md#before-you-run-a-command). The
   target runs from `PAGED_AT`.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ > "${EVIDENCE_DIR:?set the variables in Before you run a command first}/started-at"
   ```

2. Manual: establish which key is exposed, the issuer key or one replica's
   working key, and its key identifier, and since when it may have been
   exposed. Write all three down. Never write down key material. For a
   working key, start step 5 now. Count the issuer key as exposed too when a
   replica itself may be compromised, not only its working key: the Token
   Service's workload identity can have the key manager certify any working
   key, and only removing the issuer key from the verifiers ends the
   certificates made that way.

   A re-key alone does not cut off a compromised replica: the new issuer key
   answers to the same identity, so whoever holds a credential the replica
   held can have the new key certify a key of their own. So for such a
   replica, step 4 also stops it getting a new SVID, step 6 gives the new
   key a credential the replica never held, and step 10 reviews what the new
   key signs. If the compromise may reach more than one replica, through the
   image, a host or a secret they share, restarting the replicas restarts
   the compromise, and steps 6 to 9 do not contain it: tell the incident
   commander. Stopping the Token Service is a break-glass action of its own,
   with two platform administrators and a stated reason, and it pages
   security ([Who may kill](../spec/architecture.md#who-may-kill)). An image
   that may be compromised is a case for
   [Release-pipeline compromise, upstream or own](release-pipeline-compromise-upstream-or-own.md).

3. Record every Token Service replica before anything changes: a restart or a
   replacement loses what is only in a replica's memory. The logs are the
   replicas' own account and may lie; they are kept as evidence, not trusted.
   `--tail=-1` keeps every line, since with a selector `kubectl logs` keeps
   only the last 10 of each container. The files' names carry the time, so a
   second run cannot overwrite the first. The last command prints how many
   pods were recorded: it must match the replicas your deployment runs, and
   it prints nothing if a command before it failed. The Token Service is not
   packaged yet, so the names below are examples: use your deployment's.

   ```bash
   export TS_NAMESPACE=tatarusgate-system                    # the namespace the Token Service runs in
   export TS_SELECTOR=app.kubernetes.io/name=token-service   # the labels of its pods
   TS_RECORD="${EVIDENCE_DIR:?}/token-service-$(date -u +%Y%m%dT%H%M%SZ)" \
     && kubectl get pods --namespace "${TS_NAMESPACE:?}" --selector "${TS_SELECTOR:?}" --output json > "$TS_RECORD-pods.json" \
     && kubectl logs --namespace "$TS_NAMESPACE" --selector "$TS_SELECTOR" --all-containers --timestamps --prefix --tail=-1 > "$TS_RECORD-logs.txt" \
     && jq '.items | length' "$TS_RECORD-pods.json"
   ```

4. If a replica held the exposed working key, or may itself be compromised,
   keep it as evidence and take it out of service. A working key's
   certificate names the Token Service's workload, not a pod, so the replica
   that holds the key is the one that publishes the certificate with step
   2's identifier, and only the replicas' own word shows which that is. If
   none or more than one publishes it, or you cannot tell, take every
   replica that could hold it out of service, one at a time.

   The block records the pod, and only if the record names it, isolates it
   as step 3 of
   [Suspected compromise of an enforcement point](suspected-compromise-of-an-enforcement-point.md)
   does. The host is cordoned, so that the replacement lands on another one,
   and stays cordoned until it has been examined or the incident commander
   releases it. A policy with no rules selects pods labelled
   `tatarusgate.io/isolated=true`, and the pod gives up every other label.
   That takes it out of every Service, out of every policy that selects it
   by label, and out of its Deployment, which starts a replacement with a
   new working key. The pod keeps running, so it can still be examined. A
   mistyped name stops the block before anything changes. Each replica's
   files carry its name, and the record is replaced only by a good one.

   ```bash
   export TS_POD=token-service-5c7d9-fghij   # the replica to take out of service
   TS_REPLICA="${EVIDENCE_DIR:?}/replica-${TS_POD:?}"
   kubectl get pod "$TS_POD" --namespace "${TS_NAMESPACE:?}" --output json > "$TS_REPLICA-pod.tmp" \
     && jq -e --arg pod "$TS_POD" '.metadata.name == $pod and (.status.podIP | type) == "string" and (.spec.nodeName | type) == "string"' "$TS_REPLICA-pod.tmp" > /dev/null \
     && mv "$TS_REPLICA-pod.tmp" "$TS_REPLICA-pod.json" \
     && kubectl logs "$TS_POD" --namespace "$TS_NAMESPACE" --all-containers --timestamps > "$TS_REPLICA-logs-$(date -u +%Y%m%dT%H%M%SZ).txt" \
     && kubectl get networkpolicies,services,endpointslices --namespace "$TS_NAMESPACE" --output yaml > "$TS_REPLICA-network-$(date -u +%Y%m%dT%H%M%SZ).yaml" \
     && kubectl cordon "$(jq -r '.spec.nodeName' "$TS_REPLICA-pod.json")" \
     && echo '{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"tatarusgate-isolate-suspect-node"},"spec":{"podSelector":{"matchLabels":{"tatarusgate.io/isolated":"true"}},"policyTypes":["Ingress","Egress"]}}' \
       | kubectl apply --namespace "$TS_NAMESPACE" -f - \
     && kubectl label pod "$TS_POD" --namespace "$TS_NAMESPACE" --overwrite \
       $(jq -r '.metadata.labels // {} | keys[] | select(. != "tatarusgate.io/isolated") | . + "-"' "$TS_REPLICA-pod.json") \
       tatarusgate.io/isolated=true
   ```

   Then check that the isolation holds. The block reads the replica's
   record, so it also works in a new shell once `TS_POD` and `TS_NAMESPACE`
   are set. It prints two counts, each followed by what it counts: the
   EndpointSlices that still route to the pod, and the policies in the
   namespace that still select it and allow it something, such as one that
   selects every pod. Both must be 0, and a count that is missing was not
   taken. Neither sees a policy of the network plugin itself, or one that
   applies to the whole cluster: check those by the plugin's own means.

   ```bash
   TS_POD_UID=$(jq -er '.metadata.uid' "${EVIDENCE_DIR:?}/replica-${TS_POD:?}-pod.json") \
     && TS_POD_IP=$(jq -er '.status.podIP' "$EVIDENCE_DIR/replica-$TS_POD-pod.json") \
     && kubectl get endpointslices --all-namespaces --output json \
       | jq -r --arg uid "$TS_POD_UID" --arg ip "$TS_POD_IP" '[.items[] | select(any(.endpoints[]?; .targetRef.uid? == $uid or any(.addresses[]?; . == $ip))) | "\(.metadata.namespace)/\(.metadata.name)"] | "endpoint slices still routing to the pod: \(length)", .[]' \
     && kubectl get networkpolicies --namespace "${TS_NAMESPACE:?}" --output json \
       | jq -r --argjson labels '{"tatarusgate.io/isolated":"true"}' '[.items[] | select(.spec.podSelector as $s | (($s.matchLabels // {}) | to_entries | all(.key as $k | $labels[$k] == .value)) and (($s.matchExpressions // []) | all(.key as $k | if .operator == "In" then any(.values[]; . == $labels[$k]) elif .operator == "NotIn" then all(.values[]; . != $labels[$k]) elif .operator == "Exists" then $labels | has($k) else ($labels | has($k) | not) end))) | select((.spec.ingress // []) != [] or (.spec.egress // []) != []) | .metadata.name] | "policies still allowing the pod something: \(length)", .[]'
   ```

   Manual: confirm it from outside the pod, because a network plugin that
   does not enforce policies accepts them and does nothing. From a pod that
   called the Token Service before, a TCP connection to the replica's IP on
   the Token Service's port must now fail; `kubectl debug` with an image
   that has `nc` is one way. From a pod you start in `$TS_NAMESPACE` with
   only the label `tatarusgate.io/isolated=true`, a connection to the key
   manager must fail too. Never rely on the replica's own report. If a check
   fails or cannot be done, the isolation has not been shown to hold:
   snapshot what you can and remove the pod at once, with the last block of
   this step, because a replica that is not isolated can still serve and
   reach the key manager.

   For a replica that may be compromised, also stop it getting a new SVID.
   The block lists the SPIRE registration entries that select its pod UID:

   ```bash
   TS_POD_UID=$(jq -er '.metadata.uid' "${EVIDENCE_DIR:?}/replica-${TS_POD:?}-pod.json") \
     && spire entry show -selector "k8s:pod-uid:$TS_POD_UID" > "$EVIDENCE_DIR/replica-$TS_POD-spire-$(date -u +%Y%m%dT%H%M%SZ).txt"
   ```

   Manual: if an entry names this pod's UID, delete it with `spire entry
   delete -entryID <its id>`. If the only entry that matches the replica
   covers every replica, do not delete it: every replica would fail when
   its SVID expires. Keep the replica isolated instead, and record why.
   Either way, the SVID it already holds stays valid until it expires, at
   most one hour, and so does any copy taken from it.

   Snapshot the replica's memory or volumes where your platform allows.
   When the incident commander agrees that the evidence is complete, remove
   the pod; its Deployment started a replacement when it lost its labels.

   ```bash
   kubectl delete pod "${TS_POD:?}" --namespace "${TS_NAMESPACE:?}"
   ```

5. Not yet available: revoking a working key's identifier on the revocation
   stream, which no kill can name. Instead, for a working key, take its
   certificate out of the set of working-key certificates that each verifier
   holds. Start as soon as step 2 names the key: until it is out, whoever
   holds the key can mint tokens that every verifier accepts. Where
   verifiers take the set from what the replicas publish, the certificate
   drops out once step 4 takes its replica out of service. Where your
   deployment gives verifiers the set by configuration instead, remove it
   there at once, alongside steps 3 and 4, which this does not touch, and
   add there the certificate of every replica that starts from then on,
   such as step 4's replacement, or its tokens are refused. Either way,
   once step 4 is done, check that no replica still publishes it. A verifier
   that has dropped it refuses the key's tokens at once. Record the time the
   last verifier changed. Unless step 2 counted the issuer key as exposed
   too, skip steps 6 to 9.

6. Not yet available: replacing the issuer key and pushing the new key set
   over the revocation stream, which skips the usual 24-hour publication.
   Instead, for the issuer key, the custodians create the new issuer key in
   the key manager under its quorum and disable the exposed one. Record the
   time of each, and the new key's public key. Replicas already running keep
   signing with the working keys they hold. Do not restart or scale the Token
   Service until step 7 is done: the key manager has one issuer key, so a
   replica that starts now gets a certificate that no verifier trusts yet. A
   replica that renews its working key in this window cannot mint until step
   8 restarts it with the new key set; record any that does.

   If step 2 counted the issuer key as exposed because a replica may be
   compromised, the new key must not answer to any credential that replica
   held. A key answers to whatever its access policy names, and a copy of
   the replica's credential stays usable until it expires or is revoked. So
   the new key's access policy names only a new key-manager credential for
   the Token Service, such as a new role or binding, that no replica has
   held; step 8 gives it to the replicas and revokes the old one. Record the
   identity of each. Where the key manager accepts only the Token Service's
   SVID, a new credential means a new SPIFFE ID, which every verifier pins
   as the Token Service's. If that cannot be done within the incident, the
   new key answers to the identity the replica held: record that, and tell
   the incident commander that step 10's review is then all that would show
   its misuse.

7. Not yet available: publishing the new key set through TatarusGate.
   Instead, for the issuer key, add the new issuer key to the trusted key set
   of every verifier, the Token Service's own included, by your deployment's
   own configuration change, and keep the exposed key in it for now. A
   replica checks its own working key's certificate against its set before
   every mint, so the set it starts with in step 8 must hold the new key.
   Start the new key's validity no later than the time step 6 recorded, or
   the certificates it signs are refused. Record the time the last verifier
   changed.

8. Issuer key only: restart every Token Service replica, so that each signs
   only with a working key that the new issuer key certified. A restart,
   unlike a rotation, stops publishing the old certificate at once. First
   run step 3's block again: the restart ends every replica, and that
   records the ones that started since step 3, such as step 4's
   replacement, with their logs. If step 6 made a new credential, set it on
   the Token Service's Deployment, by your deployment's own means. Where
   your deployment gives verifiers the working-key certificates by
   configuration, add each restarted replica's, and remove those of the
   replicas it replaced before step 9. The first block restarts the
   replicas and keeps the mark that `kubectl rollout restart` gives the new
   pods; it keeps none if the restart is refused.

   ```bash
   export TS_DEPLOYMENT=token-service   # the Token Service's Deployment
   unset TS_RESTART_MARK
   kubectl rollout restart deployment "${TS_DEPLOYMENT:?}" --namespace "${TS_NAMESPACE:?}" \
     && TS_RESTART_MARK=$(kubectl get deployment "$TS_DEPLOYMENT" --namespace "$TS_NAMESPACE" \
       --output jsonpath='{.spec.template.metadata.annotations.kubectl\.kubernetes\.io/restartedAt}') \
     && echo "restart requested at ${TS_RESTART_MARK:?}"
   ```

   The second block waits for the rollout, records the pods, and checks that
   every pod the selector finds carries that mark, those still terminating
   included. Only then does it print `true` and record the time: from then
   on, no replica from before the restart is left. If it times out or
   prints `false`, run the second block again, not the first: old pods can
   take their grace period to go.

   ```bash
   kubectl rollout status deployment "${TS_DEPLOYMENT:?}" --namespace "${TS_NAMESPACE:?}" --timeout=10m \
     && kubectl get pods --namespace "$TS_NAMESPACE" --selector "${TS_SELECTOR:?}" \
       --field-selector=status.phase!=Succeeded,status.phase!=Failed --output json \
       | tee "${EVIDENCE_DIR:?}/token-service-restarted-$(date -u +%Y%m%dT%H%M%SZ)-pods.json" \
       | jq -e --arg mark "${TS_RESTART_MARK:?run the first block}" \
         '.items | length > 0 and all(.metadata.annotations["kubectl.kubernetes.io/restartedAt"] == $mark)' \
     && date -u +%Y-%m-%dT%H:%M:%SZ >> "$EVIDENCE_DIR/replicas-restarted-at"
   ```

   If step 6 made a new credential, revoke the old one now, with every grant
   it holds in the key manager, and record the time: no replica needs it any
   more, and from then on a copy of it opens nothing there.

9. Not yet available: removing the exposed key from every verifier through
   TatarusGate. Instead, for the issuer key, once step 8 has recorded its
   time and 61 more seconds have passed, delete the exposed key's entry from
   the trusted key set of every verifier. By then no token a replica signed
   under the exposed key is still live: a token lives at most 60 seconds,
   and verifiers allow 1 second of clock skew. The Token Service reads its
   set when a replica starts, so repeat step 8 for the change to reach it.
   Do not just end the key's validity: a certificate dated inside its window
   stays accepted, and whoever holds the key can date one that stays valid
   for up to 24 hours after the window ends. Do not delete it before step 8
   has recorded its time either: a verifier that pins the replicas'
   published certificates together refuses every token while one of them
   comes from a key it no longer trusts. Record the time the last verifier
   changed: from then on, a token signed under the exposed key is refused.

10. Manual: review what the exposed key may have signed since the time step
    2 recorded, and, if step 2 counted a replica as possibly compromised,
    what the new key has signed since step 6. For the issuer key, take the
    key manager's own log of its signatures with each key. Each should be a
    certificate that a Token Service replica asked for when it started or
    renewed its working key. Every replica calls as the same identity, so
    the caller does not tell a replica from anyone else who holds that
    identity: match each signature by its time to a replica's start in the
    pod records of steps 3 and 8, or to a renewal, and list any other, with
    its time and caller, because it certified a key someone else may hold.
    The log must show the certificates of the replicas that step 8 started.
    If it does not, it does not record these signatures, or has not caught
    up yet, and the review waits until it does. A copy of the key used
    outside the key manager leaves no record there.

    Not yet available: listing the calls made with a token the Token Service
    never minted, which is how a forged token shows.
    `reconcile_ledger_and_wal` in `tatarus-audit-ledger` flags a high-impact
    call with no mint record, but no service runs it. Until one does, record
    this part of the review as open.

11. Manual: tell the tenants' on-call contacts that a call whose token was
    signed under the exposed key is refused with 401 `invalid_token` until
    their workload exchanges for a new token, and that calls also fail
    while replicas restart. Each restart ends the delegation trees that
    replica held, unless your deployment keeps them elsewhere, and their
    workloads then start new trees.

## Exit check

- For a working key, no verifier's set holds its certificate, and no replica
  publishes it. Record when the last verifier changed.
- For the issuer key, the key manager shows the exposed key disabled and the
  new key in use, and every verifier's trusted key set, the Token Service's
  own included, holds the new key and lacks the exposed one. Record when the
  last verifier changed. If step 6 made a new credential, the new key's
  access policy names it alone, and the key manager's log shows no call
  with the old credential after step 8 revoked it.
- A token from each new or restarted replica is accepted by every verifier,
  and a token signed under the exposed key, presented after the last
  verifier changed, is refused (`OPS-057`). No command presents a token yet:
  check the first by your deployment's own means, replica by replica, such
  as a call through each verifier with a token that replica minted. Calls
  succeeding in general do not show it, since another replica may have
  minted their tokens. Record the second as open.
- If step 4 isolated a replica, it is gone, or still isolated: step 4's
  check block, run again, prints both counts as 0, and the connections from
  outside still fail.
- Step 10's review is recorded: each signature with the exposed key that no
  replica asked for, or that there was none, and the reconciliation, open
  until it runs.

## Drill record

Unconfirmed: no drill has run. The emergency issuer re-key and tenant re-key
drill, twice a year ([Drills](../deployment.md#drills)), measures the 1-hour
target. Record each run below (`OPS-046`), timed from `paged-at`; a miss
changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Re-keyed in | Old tokens refused after | Target met | Record |
|---|---|---|---|---|---|---|
