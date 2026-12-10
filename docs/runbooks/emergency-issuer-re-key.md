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
enforces. If step 6 gives the Token Service a new identity, step 8 stops it,
which needs two platform administrators as well.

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
Workloads then exchange for new tokens or, where the replica that held their
tree restarted, start a new tree, and their calls succeed again. A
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
itself, so a restart ends the trees that replica held, unless your deployment
keeps them elsewhere, and their workloads start new trees. Step 8 restarts
every replica, and step 9 does it again. If step 6 gives the Token Service a
new identity, step 8 stops every replica at once instead, a break-glass
action that two platform administrators approve: from then until the
replicas run under the new identity, and every verifier and every other
party that admits the Token Service by its SPIFFE ID admits the new one, no
token is minted or accepted, and that outage counts against the 1-hour
target too. The exposed key is then removed during the stop, and step 9
restarts nothing. If
the incident commander judges that the exposed key must go sooner, for
example because the key manager's log shows a certificate that no replica
asked for (step 10), they can restart the replicas with a key set that holds
only the new key and then change every other verifier once. Calls through
each verifier are then refused from the restarts until that verifier changes.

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
   replica, step 4 also stops it getting a new SVID, step 6 gives the new key
   an identity whose proof the replica never held, and step 10 reviews what
   the new key signs. If the compromise may reach more than one replica,
   through the image, a host or a secret they share, restarting the replicas
   restarts the compromise, and steps 6 to 9 do not contain it: tell the
   incident commander. Stopping the Token Service is a break-glass action of
   its own, with two platform administrators and a stated reason, and it
   pages security ([Who may kill](../spec/architecture.md#who-may-kill)). An
   image that may be compromised is a case for
   [Release-pipeline compromise, upstream or own](release-pipeline-compromise-upstream-or-own.md).

   If a replica may be compromised, the same identity is also the one the
   key manager lets derive keys for the Token Service: user handles from the
   subject-map master (`derive_user_handle` in `tatarus-token-service`) and,
   under the specification, each tenant's daily approval-code key
   ([Key classes](../spec/architecture.md#key-classes)). A derivation takes
   whatever tenant and day the caller names, so whoever held the identity
   could derive any tenant's approval-code key for any day, past or to come,
   and the handle of any user they can name, which links a pseudonymous
   handle in a receipt or a log to that user. Tell the incident commander
   that entry-mode approval codes are void from when the exposure may have
   begun, and that pending tickets must be reissued. Reissued tickets get
   codes from the same master, so they are protected only once it is
   replaced: until then entry mode no longer binds an approval to the Token
   Service's notice. The incident commander decides whether to hold
   entry-mode approvals until the master is replaced, has the entry-mode
   approvals granted since the exposure may have begun reviewed, and
   records both.

   Not yet available: replacing the approval-code master, which no command
   or written procedure does. Until it is replaced, the codes of days to
   come are exposed too: the incident commander records that as open, and
   the exit check lists it.

3. Record every Token Service replica before anything changes: a restart or a
   replacement loses what is only in a replica's memory. The logs are the
   replicas' own account and may lie; they are kept as evidence, not trusted.
   `--tail=-1` keeps every line, since with a selector `kubectl logs` keeps
   only the last 10 of each container. The files' names carry the time, so a
   second run cannot overwrite the first. The last command prints how many
   pods were recorded: it must match the replicas your deployment runs, and
   it prints nothing if a command before it failed. The Token Service is not
   packaged yet, so the names in the first block are examples: use your
   deployment's, and take the SPIFFE ID from your own record, never from a
   replica. Set them once; step 8 runs the second block again, not this one.

   ```bash
   export TS_NAMESPACE=tatarusgate-system                    # the namespace the Token Service runs in
   export TS_SELECTOR=app.kubernetes.io/name=token-service   # the labels of its pods
   export TS_SPIFFE_ID=spiffe://example.org/ns/tatarusgate-system/sa/token-service   # the SPIFFE ID its replicas run as
   export TS_DEPLOYMENT=token-service                        # its Deployment
   export TS_CONTAINER=token-service                         # the Token Service's own container in each pod
   ```

   ```bash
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
   mistyped name, or an unset variable, stops the block before anything
   changes. Each replica's files carry its name and the time. The first good
   record is also kept as `replica-<pod>-pod.json` and never replaced, so
   running the block again on a replica already isolated cannot lose the
   labels it had; the labels it removes are those the pod has now.

   Before any change, the block also saves the SPIRE entries that select the
   pod's UID and every entry that issues `$TS_SPIFFE_ID`: a registrar that
   selects pods by label withdraws the pod's entry once its labels go, and
   the record of it would go too. The listing does not hold up the
   isolation: if a `spire` line fails, for example with `Forbidden` because
   the `pods/exec` grant the README describes has not arrived, or hangs,
   which the README's `spire` ends after 60 seconds, the block says so and
   goes on. Then run the SPIRE block below once the grant is in
   place, and record that its listing was taken after the relabelling.

   ```bash
   export TS_POD=token-service-5c7d9-fghij   # the replica to take out of service
   TS_REPLICA="${EVIDENCE_DIR:?}/replica-${TS_POD:?}" && TS_AT=$(date -u +%Y%m%dT%H%M%SZ) \
     && kubectl get pod "$TS_POD" --namespace "${TS_NAMESPACE:?}" --output json > "$TS_REPLICA-pod-$TS_AT.json" \
     && jq -e --arg pod "$TS_POD" '.metadata.name == $pod and (.metadata.uid | type) == "string" and (.status.podIP | type) == "string" and (.spec.nodeName | type) == "string"' "$TS_REPLICA-pod-$TS_AT.json" > /dev/null \
     && { [ -e "$TS_REPLICA-pod.json" ] || cp "$TS_REPLICA-pod-$TS_AT.json" "$TS_REPLICA-pod.json"; } \
     && { spire entry show -selector "k8s:pod-uid:$(jq -r '.metadata.uid' "$TS_REPLICA-pod-$TS_AT.json")" -output json > "$TS_REPLICA-spire-$TS_AT.json" \
          && spire entry show -spiffeID "${TS_SPIFFE_ID:?}" -output json > "$TS_REPLICA-spire-by-id-$TS_AT.json" \
          || echo "SPIRE entries not listed: run the SPIRE block of step 4 once the grant is in place"; } \
     && kubectl logs "$TS_POD" --namespace "$TS_NAMESPACE" --all-containers --timestamps > "$TS_REPLICA-logs-$TS_AT.txt" \
     && kubectl get networkpolicies,services,endpointslices --namespace "$TS_NAMESPACE" --output yaml > "$TS_REPLICA-network-$TS_AT.yaml" \
     && kubectl cordon "$(jq -r '.spec.nodeName' "$TS_REPLICA-pod-$TS_AT.json")" \
     && echo '{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"tatarusgate-isolate-suspect-node"},"spec":{"podSelector":{"matchLabels":{"tatarusgate.io/isolated":"true"}},"policyTypes":["Ingress","Egress"]}}' \
       | kubectl apply --namespace "$TS_NAMESPACE" -f - \
     && kubectl label pod "$TS_POD" --namespace "$TS_NAMESPACE" --overwrite \
       $(jq -r '.metadata.labels // {} | keys[] | select(. != "tatarusgate.io/isolated") | . + "-"' "$TS_REPLICA-pod-$TS_AT.json") \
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
   reach the key manager. Do the same unless you know that the network
   plugin cuts connections that were open before the policy: these checks
   try only new connections, and a connection the replica already holds to
   the key manager would survive them.

   For a replica that may be compromised, also stop it getting a new SVID.
   The block saves again the entries that issue `$TS_SPIFFE_ID` and those
   that select the pod's UID, and prints `true` only if no entry selects the
   UID. `false`, or nothing, means that the replica still has an entry of
   its own, or that the listing failed.

   ```bash
   TS_POD_UID=$(jq -er '.metadata.uid' "${EVIDENCE_DIR:?}/replica-${TS_POD:?}-pod.json") \
     && TS_AT=$(date -u +%Y%m%dT%H%M%SZ) \
     && spire entry show -spiffeID "${TS_SPIFFE_ID:?}" -output json > "$EVIDENCE_DIR/replica-$TS_POD-spire-by-id-$TS_AT.json" \
     && spire entry show -selector "k8s:pod-uid:$TS_POD_UID" -output json | tee "$EVIDENCE_DIR/replica-$TS_POD-spire-$TS_AT.json" | jq -e '.entries == []'
   ```

   Manual: an entry that selects the pod's UID is the replica's own: delete
   it with `spire entry delete -entryID <its id>`, wait a minute, and run
   the block again. If a controller made that entry, it makes it again for
   as long as the pod still matches what it registers, and the block prints
   `false`. If the first listing held no entry of its own, the replica's
   SVID comes from an entry in the `spire-by-id` listing that covers every
   replica. Do not
   delete that one: every replica would fail when its SVID expires. Unless
   it selects on a label that the first block removed, it still matches the
   isolated pod, whose namespace and service account the relabelling does
   not change, so the SPIRE agent on its host keeps giving the replica a new
   SVID, over a socket that no network policy covers, for as long as the pod
   runs. In both cases, take the snapshot below and remove the pod as soon
   as it is done, rather than keep the replica isolated, and record why.
   Once its own entry is deleted, or once the pod is gone, the SVID the
   replica last received stays valid until it expires, at most one hour, and
   so does any copy taken from it.

   Snapshot the replica's memory or volumes where your platform allows. A
   memory snapshot holds the replica's working private key: it goes to the
   platform's restricted forensic store, never into `$EVIDENCE_DIR`. Then
   remove the pod: at once in the cases above, and otherwise when the
   incident commander agrees that the evidence is complete. Its Deployment
   started a replacement when it lost its labels. The block's first line
   keeps the logs written since the first block, and a failure there does
   not hold up the delete.

   ```bash
   kubectl logs "${TS_POD:?}" --namespace "${TS_NAMESPACE:?}" --all-containers --timestamps > "${EVIDENCE_DIR:?}/replica-$TS_POD-logs-$(date -u +%Y%m%dT%H%M%SZ).txt"
   kubectl delete pod "${TS_POD:?}" --namespace "${TS_NAMESPACE:?}"
   ```

5. Not yet available: revoking a working key's identifier on the revocation
   stream, which no kill can name. Instead, for a working key, take its
   certificate out of the set of working-key certificates that each verifier
   holds. Start as soon as step 2 names the key: until it is out, whoever
   holds the key can mint tokens that every verifier accepts. Where
   verifiers take the set from what the replicas publish, the certificate
   drops out of each verifier when it next reads that set once step 4 has
   taken the replica out of service; until then the verifier accepts the
   key's tokens. Force that refresh where your deployment allows it, and
   record when each verifier's set no longer holds the certificate. Where your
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
   8 restarts it with the new key set; record any that does. Under a new
   identity (below), a replica that starts between this step and step 8 is
   refused a certificate and does not start, and one that renews is refused
   and keeps its current key. So take replicas out of service under step 4
   before this step where you can: a replacement for one taken out later
   cannot start, and capacity stays down until step 8.

   If step 2 counted the issuer key as exposed because a replica may be
   compromised, the new key must not answer to any identity that replica
   held. A replica holds the proof of an identity, not a role: its SVID, or
   the projected service-account token that cloud workload identity
   exchanges for a role. A copy of either stays usable until it expires. So
   a new role or binding that trusts the Token Service's existing service
   account or SPIFFE ID is not new: a copy of the replica's token assumes
   it. The new key's access policy must name only an identity whose proof no
   replica has held: a new service account, with a role that trusts it
   alone, and a new SPIFFE ID issued to it. The key manager in the
   specification, and `AccessPolicy` in `tatarus-crypto`, admit a caller by
   its SPIFFE ID alone, and one ID per key, so there the new SPIFFE ID is
   the new identity. Record the old identity and the new one.

   Before any grant changes, list every grant the old identity holds in
   the key manager, and save the list in `$EVIDENCE_DIR`. It should hold the
   issuer key; the subject-map master, from which `derive_user_handle`
   derives user handles as the Token Service; and, under the specification,
   the approval-code master. The new identity gets each of them: the new
   issuer key, whose policy names it alone from the start, in place of the
   exposed one, and in step 8 the same masters. A derivation does not depend
   on the caller (`derive` in `tatarus-crypto`'s key store), so handles and
   codes stay the same. A grant left out would make every root mint that
   needs a user handle, or every entry-mode code, fail after step 8.

   The new SPIFFE ID is also the subject of every working-key certificate a
   replica gets, and each verifier pins exactly one Token Service SPIFFE ID
   and refuses the whole published set if one certificate names another
   (`pin_certified_with_retired` in `tatarus-token-service`). So the
   replicas cannot move to it one at a time: step 8 stops them all, moves
   the masters and the verifiers' pins while none runs, and starts them all
   under the new identity. Prepare now, by your deployment's own means: the
   new service account, the SPIRE entry that gives it the new SPIFFE ID,
   the Token Service's configuration naming that ID, and the change to each
   verifier's pinned Token Service SPIFFE ID, ready to apply.

   Verifiers are not the only parties that admit the Token Service by its
   SPIFFE ID. List every other one, save the list in `$EVIDENCE_DIR`, and
   prepare the new ID at each: the federated credentials on Entra
   applications or agent identity blueprints, where only the Token
   Service's SPIFFE IDs are federated
   ([Entra and cloud federation](../spec/architecture.md#entra-and-cloud-federation)); the trust of cloud
   security token services and roles; the auth roles of external credential
   vaults; and any client that authorises the Token Service's server
   identity over mutual TLS. One left out refuses the new ID after step 8,
   and delegation or brokering through it fails.

   The cutover stops the Token Service, which is a break-glass action of its
   own ([Who may kill](../spec/architecture.md#who-may-kill)): two platform
   administrators approve it with a stated reason, security is paged, and
   the approval, with both names and the reason, is recorded in
   `$EVIDENCE_DIR` before the stop. Ask for it now. If a reconciler, such as
   Argo CD or Flux with self-heal, manages the Deployment, suspend it for
   the Deployment before the stop and change the Deployment only with the
   blocks below: a reconciler would restore the replicas mid-cutover under
   the old service account, which the new key now refuses. Commit the new
   service account to its source once the cutover is done. Set the new
   service account's name once:

   ```bash
   export TS_NEW_SERVICE_ACCOUNT=token-service-rekeyed   # the service account step 6 made
   ```

   If a new identity cannot be made within the incident, the new key, and
   the masters, answer to the identity the replica held: record that, and
   tell the incident commander that step 10's review is then all that would
   show misuse of the new key. The exit check then records this as open
   rather than passing it.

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
   run step 3's second block again: the restart ends every replica, and that
   records the ones that started since step 3, such as step 4's
   replacement, with their logs. If step 6 made a new identity, skip to the
   cutover below. Otherwise, where your deployment gives verifiers the
   working-key certificates by configuration, add each restarted replica's,
   and remove those of the replicas it replaced before step 9. The first
   block restarts the replicas one at a time and keeps the mark that
   `kubectl rollout restart` gives the new pods; it keeps none if the
   restart is refused.

   ```bash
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

   The cutover, only if step 6 made a new identity, stops every replica at
   once and starts them all under it, in place of the first block. Every
   call fails from the stop until the replicas run under the new identity
   and every verifier and every party on step 6's list admits it, and that
   time counts against the target. Run it only once the break-glass approval
   step 6 asked for is recorded, and any reconciler is suspended. The first
   cutover block saves the Deployment once and never overwrites it, so that
   it keeps the replica count from before the stop. It then scales the Token
   Service to zero and records the time. Its last line prints `pods left:`
   and their names, leaving out pods that have already ended, such as
   evicted ones; run that line again until it prints 0.

   ```bash
   [ -s "${EVIDENCE_DIR:?}/token-service-deployment.json" ] || kubectl get deployment "${TS_DEPLOYMENT:?}" --namespace "${TS_NAMESPACE:?}" --output json > "$EVIDENCE_DIR/token-service-deployment.json"
   jq -e '.spec.replicas > 0' "${EVIDENCE_DIR:?}/token-service-deployment.json" \
     && kubectl scale deployment "${TS_DEPLOYMENT:?}" --namespace "${TS_NAMESPACE:?}" --replicas=0 \
     && date -u +%Y-%m-%dT%H:%M:%SZ >> "$EVIDENCE_DIR/replicas-stopped-at"
   kubectl get pods --namespace "${TS_NAMESPACE:?}" --selector "${TS_SELECTOR:?}" \
     --field-selector=status.phase!=Succeeded,status.phase!=Failed --output json \
     | jq -r '"pods left: \(.items | length)", (.items[] | .metadata.name)'
   ```

   If the saved Deployment already shows 0 replicas, because the Token Service
   was stopped under step 2, the block prints `false` and scales nothing. Then
   write the time of that stop, from the incident record, to
   `replicas-stopped-at` yourself
   (`echo <time> >> "$EVIDENCE_DIR/replicas-stopped-at"`), and set the count
   it ran before the stop, from the same record, in `TS_REPLICAS`, which the
   second cutover block then uses: `export TS_REPLICAS=<count>`. Never edit
   the saved file.

   Manual: while no replica runs, and recording the time of each, apply
   what step 6 prepared. In the key manager, move the subject-map and
   approval-code masters, and any other grant on step 6's list, from the
   old identity to the new one in one change, as the specification's one
   identity per key requires. Create the SPIRE entry for the new service
   account, and set the Token Service's configuration to the new SPIFFE ID;
   a change that carries no replica count, such as this one, starts nothing
   while the Deployment runs no replica. Change every verifier's pinned
   Token Service SPIFFE ID to the new one. Where a verifier holds the
   working-key certificates by configuration, remove from it, in the same
   change as the pin, every certificate that names the old SPIFFE ID,
   expired ones included: one left in the set makes the verifier refuse the
   whole set, and with it every token. Add each restarted replica's
   certificate once it has one. Add the new ID at every party on step 6's
   list. Once 61 seconds have passed since the time in `replicas-stopped-at`,
   no token a replica signed under the exposed key is still live: delete
   the exposed key's entry from every verifier's trusted key set, the Token
   Service's own included, now, so that the replicas start without it and
   step 9 needs no second restart.

   The second cutover block starts every replica under the new service
   account in one change, with the replica count saved before the stop, or
   `TS_REPLICAS` where it is set, and a mark of its own, so that the
   credential and the restart are one rollout. It keeps no mark if the
   change is refused. Then run the second block above, which waits for the
   replicas and records the time.

   ```bash
   unset TS_RESTART_MARK
   TS_MARK=$(date -u +%Y-%m-%dT%H:%M:%SZ) \
     && TS_PATCH=$(jq -ce --arg sa "${TS_NEW_SERVICE_ACCOUNT:?}" --arg mark "$TS_MARK" --arg n "${TS_REPLICAS:-}" '(if $n == "" then .spec.replicas else ($n | tonumber) end) as $r | if ($r | type) == "number" and $r > 0 and ($r | floor) == $r then {spec: {replicas: $r, template: {metadata: {annotations: {"kubectl.kubernetes.io/restartedAt": $mark}}, spec: {serviceAccountName: $sa}}}} else error("no replica count: the saved Deployment holds none, and TS_REPLICAS is not set to one") end' "${EVIDENCE_DIR:?}/token-service-deployment.json") \
     && kubectl patch deployment "${TS_DEPLOYMENT:?}" --namespace "${TS_NAMESPACE:?}" --patch "$TS_PATCH" \
     && TS_RESTART_MARK=$TS_MARK && echo "restart requested at $TS_RESTART_MARK"
   ```

   Manual: once the second block has printed `true`, check in the key
   manager's own log that a restarted replica, calling as the new identity,
   has used each grant on step 6's list: a certificate from the new issuer
   key, a user-handle derivation, and an approval-code derivation where the
   Token Service makes one. A refusal means a grant is missing: give it to
   the new identity, never back to the old one. Check, too, that each party
   on step 6's list has admitted the new ID. Only then revoke the old
   identity: remove any grant it still holds, the role or binding that
   trusts it, and the old ID at every party on step 6's list. Before you
   delete its SPIRE entry and its service account, list who else uses them:

   ```bash
   kubectl get pods --namespace "${TS_NAMESPACE:?}" --output json \
     | jq -r --arg sa "$(jq -r '.spec.template.spec.serviceAccountName // "default"' "${EVIDENCE_DIR:?}/token-service-deployment.json")" \
       '.items[] | select((.spec.serviceAccountName // "default") == $sa) | .metadata.name' \
     | tee "$EVIDENCE_DIR/old-service-account-users.txt"
   spire entry show -spiffeID "${TS_SPIFFE_ID:?}" -output json > "$EVIDENCE_DIR/old-spiffe-id-entries.json"
   ```

   Delete the service account and the entries only if no pod is listed, and
   every entry listed is the Token Service's alone; a pod that step 4 kept
   isolated is a reason to remove it first. Otherwise remove only the old
   identity's grants and trust, and record why. Record the time. From then
   on a copy of its proof opens nothing in the key manager. If a grant has
   had no call to use it, such as the approval-code master when no
   entry-mode approval has come, the incident commander decides whether to
   wait or to revoke without that check, and records the decision; the move
   has already taken that master from the old identity.

9. Not yet available: removing the exposed key from every verifier through
   TatarusGate. Instead, for the issuer key, once step 8 has recorded its
   time and 61 more seconds have passed, delete the exposed key's entry from
   the trusted key set of every verifier. By then no token a replica signed
   under the exposed key is still live: a token lives at most 60 seconds, and
   verifiers allow 1 second of clock skew. The Token Service reads its set
   when a replica starts, so repeat step 8's rolling restart, its first and
   second blocks, for the change to reach it. After a cutover, step 8
   deleted the exposed key while no replica ran, so the replicas started
   without it: check that every verifier's set lacks it, and restart
   nothing. Do not
   just end the key's validity: a certificate dated inside its window stays
   accepted, and whoever holds the key can date one that stays valid for up
   to 24 hours after the window ends. Do not delete it before step 8 has
   recorded its time either: a verifier that pins the replicas' published
   certificates together refuses every token while one of them comes from a
   key it no longer trusts. Record the time the last verifier changed: from
   then on, a token signed under the exposed key is refused.

10. Manual: review what the exposed key may have signed since the time step 2
    recorded, and, if step 2 counted a replica as possibly compromised, what
    the new key has signed since step 6. For the issuer key, take the key
    manager's own log of its signatures with each key. Each should be a
    certificate that a Token Service replica asked for when it started or
    renewed its working key. Every replica calls as the same identity, so the
    caller does not tell a replica from anyone else who holds that identity.
    Match one to one, not by time alone, since step 8 starts every replica
    within seconds: each start of the Token Service's container in the pod
    records of steps 3 and 8, counting each restart that its own
    `restartCount` shows, not a sidecar's
    (`.status.containerStatuses[] | select(.name == env.TS_CONTAINER)`),
    accounts for exactly one signature, and each renewal of a working key,
    which a replica makes before its 12 hours run out, for one. List every
    signature left over, with its time and caller, because it certified a key
    someone else may hold. The log must show the certificates of the replicas
    that step 8 started. If it does not, it does not record these signatures,
    or has not caught up yet, and the review waits until it does. A copy of
    the key used outside the key manager leaves no record there.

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
  last verifier changed.
- If step 2 counted a replica as possibly compromised, and step 6 made a
  new identity: the new key's access policy, and that of each master on
  step 6's list, names the new identity alone; the role or binding behind
  it trusts only the new service account and SPIFFE ID; every verifier pins
  the new SPIFFE ID, and every party on step 6's list admits the new ID and
  no longer the old; the break-glass approval of the stop is recorded; step
  8's check of each grant, and its revocation of the old identity, are
  recorded; and the key manager's log shows no call by the old identity that
  it allowed after that. Record any call it refused, and report it to the
  incident commander: it is evidence, not a failure of this check. No pod
  that step 3's second block recorded before the stop ran as the new
  service account, and those records hold at least one pod: in step 6's
  shell, the block below must print `true`. Nothing, or `false`, fails.

  ```bash
  TS_STOP=$(head -n 1 "${EVIDENCE_DIR:?}/replicas-stopped-at" | tr -d ':-')
  TS_BEFORE=()
  for f in "$EVIDENCE_DIR"/token-service-[0-9]*-pods.json; do
    t=${f##*/token-service-}; t=${t%-pods.json}
    if [ -n "$TS_STOP" ] && [ -e "$f" ] && [[ $t < $TS_STOP ]]; then TS_BEFORE+=("$f"); fi
  done
  [ ${#TS_BEFORE[@]} -gt 0 ] \
    && jq -s -e --arg sa "${TS_NEW_SERVICE_ACCOUNT:?}" '[.[].items[]] | length > 0 and all(.[]; .spec.serviceAccountName != $sa)' "${TS_BEFORE[@]}"
  ```

  Where step 6 could not make a new identity, this check does not pass:
  record, with the incident commander's name, that the new key and the
  masters still answer to an identity a compromised replica held, as open
  risk.
- A token from each new or restarted replica is accepted by every verifier,
  and a token signed under the exposed key, presented after the last
  verifier changed, is refused (`OPS-057`). No command presents a token yet:
  check the first by your deployment's own means, replica by replica, such
  as a call through each verifier with a token that replica minted. Calls
  succeeding in general do not show it, since another replica may have
  minted their tokens. Record the second as open.
- If step 4 took a replica out of service, its host stays cordoned until it
  has been examined or the incident commander releases it. A replica that
  step 2 counted as possibly compromised is gone: a shared SPIRE entry
  would keep renewing its SVID, and no listing by its UID shows that. A
  replica kept for its working key alone may stay isolated, with the
  reason recorded, while step 4's check block, run again, prints both
  counts as 0, the connections from outside still fail, and no SPIRE entry
  selects its UID. In step 4's shell, with `TS_POD` set to each replica it
  took out of service, the first line must print `true` unless the
  incident commander has released the host. For a replica that may be
  compromised, the second must print `gone`; for one kept isolated, the
  third must print `true`:

  ```bash
  TS_NODE=$(jq -er '.spec.nodeName' "${EVIDENCE_DIR:?}/replica-${TS_POD:?}-pod.json") && kubectl get node "$TS_NODE" --output json | jq -e '.spec.unschedulable == true'
  kubectl get pod "${TS_POD:?}" --namespace "${TS_NAMESPACE:?}" --output name 2>&1 | grep -q 'NotFound' && echo gone
  TS_POD_UID=$(jq -er '.metadata.uid' "${EVIDENCE_DIR:?}/replica-${TS_POD:?}-pod.json") && spire entry show -selector "k8s:pod-uid:$TS_POD_UID" -output json | jq -e '.entries == []'
  ```

- If step 2 counted a replica as possibly compromised, the approval-code
  master's replacement is recorded as open, with the incident commander's
  decision on entry-mode approvals and the review of those granted since
  the exposure may have begun.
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
