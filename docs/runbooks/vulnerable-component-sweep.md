# Vulnerable component sweep

> **Today:** the Registry's AgentBOM index, the one command that lists every
> backend with a named component version, and backend quarantine are not
> built ([Read this first](README.md#read-this-first)). The steps say what
> each part must achieve and how to do it by hand until then.

## Trigger

An advisory naming a component version

An advisory from a vendor, a distribution, a CVE feed or your own scanners
that names a component and its affected versions. Nothing watches advisories
for registered backends yet. For TatarusGate's own dependencies, Verified CI
checks advisories only in the Rust workspaces, on every change and weekly
(`cargo deny`). Its other dependencies, such as the Go controller's and the
Python reference gateway's, are checked only when a pull request changes them
(dependency review). No release has been published, so a fix reaches no
running instance by itself. To find the running TatarusGate components an
advisory affects, list the image digest of every running container as step 3
of [Release pipeline compromise](release-pipeline-compromise-upstream-or-own.md)
does, and match each digest to the build it came from. This runbook stops
registered backends; stopping a gateway or the controller is a break-glass
action of its own ([Who may kill](../spec/architecture.md#who-may-kill)).

## Owner

Supply-chain security

Supply-chain security is not yet a role in the specification's roles table
(`OPS-Q5`).

## Target

Every affected backend listed and quarantined in 30 minutes

The clock starts at `PAGED_AT`: when the advisory reached supply-chain
security. It stops when the last affected or unknown backend has stopped for
good, in every cluster it runs in, or has had its routes removed.

## What stops while it runs

The quarantined backends

Every tool of a quarantined backend stops, for every tenant that uses it.
That includes every backend whose verdict is still `unknown`, until its owner
answers. Backends that are not quarantined keep working.

## Steps

1. Record the advisory and when work starts. The target runs from
   `PAGED_AT`, the time the advisory reached supply-chain security.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

   Manual: write down the advisory's identifier, the component, its affected
   and fixed versions, and where the advisory came from.

2. Not yet available: listing every backend that contains the component
   version from the Registry's AgentBOM index (`tatarusctl inventory export`
   is planned, not built). Instead, list every registered backend from the
   signed Registry file, then give each one a verdict. `jq` reads the file
   without checking its reviewers' signatures, so take it from your
   deployment's source repository, not from a copy. The number printed is how
   many backends are registered, and must not be 0.

   ```bash
   export REGISTRY_FILE=/path/to/registry.dsse.json   # the signed Registry file, from your deployment's source repository
   jq -r '[.payload | @base64d | fromjson | (.backends // []) + (.remote_saas_mcp // []) | .[].name] | unique | .[]' \
     "${REGISTRY_FILE:?}" > "$EVIDENCE_DIR/registered-backends.txt" \
     && wc -l < "$EVIDENCE_DIR/registered-backends.txt"
   touch "$EVIDENCE_DIR/verdicts.tsv" "$EVIDENCE_DIR/stop.tsv" "$EVIDENCE_DIR/routes-removed.tsv" "$EVIDENCE_DIR/stop-checks.tsv"
   ```

   Write one line to `$EVIDENCE_DIR/verdicts.tsv` for every backend in
   `registered-backends.txt`: its name, its verdict (`affected`,
   `not-affected` or `unknown`), and where the verdict came from (`sbom` for
   its software bill of materials, or its owner's name and the time they
   answered), separated by tabs. An `unknown` backend is stopped like an
   affected one until it is resolved. Write each affected or unknown backend
   you run in Kubernetes to `$EVIDENCE_DIR/stop.tsv`, one line for each
   cluster it runs in: its name, the `kubectl` context of that cluster, its
   namespace and its Deployment, separated by tabs. A backend left out of a
   cluster it runs in keeps running there, and no later check notices.

3. Not yet available: quarantining a backend in the Registry, which hides it
   until two people lift the quarantine. The controller's
   `QuarantineBackend` is library code. Instead, stop each backend in
   `stop.tsv` at the platform, in a way that can be undone once it is
   patched. Do not kill the backend: a quarantine is lifted after the fix,
   and no command lifts a kill. First keep each backend's Deployment
   definition, which the restore needs. The first line prints every line of
   `stop.tsv` that does not have four fields, none of them empty: it must
   print nothing before you go on, so correct `stop.tsv` and run it again.
   The loop prints `not saved` for a backend whose definition it could not
   get. Running it again keeps the first copy of each and saves only what is
   missing. A line with a missing field stops the loop with an error that
   names its backend.

   ```bash
   awk -F '\t' 'NF != 4 || $1 == "" || $2 == "" || $3 == "" || $4 == ""' "$EVIDENCE_DIR/stop.tsv"
   while IFS=$'\t' read -r BACKEND CTX NS DEPLOY || [ -n "$BACKEND" ]; do
     SAVED="$EVIDENCE_DIR/deployment.${CTX//\//_}.$NS.${DEPLOY:?the line of $BACKEND in stop.tsv lacks a field}.json"
     [ -s "$SAVED" ] || kubectl get deployment "$DEPLOY" --context "$CTX" --namespace "$NS" --output json > "$SAVED" \
       || printf 'not saved: %s in %s\n' "$BACKEND" "$CTX"
   done < "$EVIDENCE_DIR/stop.tsv"
   ```

4. Manual: hold each Deployment in `stop.tsv` at zero before step 5 scales
   it, if something else sets its replica count, or the scale will not last.
   A GitOps controller with automated sync, such as Argo CD with self-heal or
   Flux, puts back the count in the repository it syncs from, and an event
   autoscaler such as KEDA scales the Deployment up again when its trigger
   fires. A revert brings the vulnerable version back. The namespace's
   owner, or whoever runs that controller, holds it: commit `replicas: 0` to
   that repository or suspend the application's sync, and pause a KEDA
   ScaledObject at zero (its `autoscaling.keda.sh/paused-replicas: "0"`
   annotation, in KEDA versions that have it). A HorizontalPodAutoscaler
   does not scale a Deployment up from zero unless its `minReplicas` is 0,
   which only a feature gate allows; hold such a one too. Record what was
   held and by whom, so that step 8's restore undoes it. If nobody can hold
   it within the target, scale anyway, and repeat steps 5 and 6 every sync or
   polling interval until someone does.

5. Scale each backend in `stop.tsv` to zero. The block scales only a backend
   whose definition step 3 saved, and prints `not scaled` for any other.

   ```bash
   while IFS=$'\t' read -r BACKEND CTX NS DEPLOY || [ -n "$BACKEND" ]; do
     [ -s "$EVIDENCE_DIR/deployment.${CTX//\//_}.$NS.${DEPLOY:?the line of $BACKEND in stop.tsv lacks a field}.json" ] \
       && kubectl scale deployment "$DEPLOY" --context "$CTX" --namespace "$NS" --replicas=0 \
       || printf 'not scaled: %s in %s\n' "$BACKEND" "$CTX"
   done < "$EVIDENCE_DIR/stop.tsv"
   ```

   Manual: for an affected or unknown backend you do not run, such as a SaaS
   service, remove its routes through your deployment's route configuration,
   with a second approver. Add a line to `$EVIDENCE_DIR/routes-removed.tsv`
   for each: its name, both people's names and the time the routes were
   removed, as `date -u +%Y-%m-%dT%H:%M:%SZ` prints it, four fields
   separated by tabs.

   Manual: a backend that still prints `not saved` or `not scaled` after
   one retry keeps serving. Its line in `stop.tsv` may be wrong, or it may
   not be a Deployment, such as a StatefulSet. Correct the line and run
   steps 3 and 5 again, or stop it another way within the target: remove its
   routes as above and add it to `routes-removed.tsv`. Leave its line in
   `stop.tsv`; the exit check accepts a backend whose routes were removed.

6. Check that no line of `stop.tsv` runs a pod, Terminating ones included.
   The pods are listed by the `matchLabels` of each Deployment's selector,
   from the copy step 3 saved. Those can match more pods than the
   Deployment's own, never fewer, so check any pod listed that is not the
   backend's. A pod that has finished, such as an evicted one, runs nothing
   and is not listed. For each line the block prints, and appends to
   `stop-checks.tsv`, `stopped` or `running` with the backend, the context,
   the time and any pods left. It prints `not checked` and the reason, and
   appends nothing, when it has no saved selector or `kubectl` failed. Run
   it until every line says `stopped`, and again one sync or polling
   interval after step 4's hold. A Deployment whose selector has only
   `matchExpressions` prints `not checked` with `no saved selector`: list its
   pods by hand, and append its `stopped` or `running` line to
   `stop-checks.tsv` by hand in the same form.

   ```bash
   while IFS=$'\t' read -r BACKEND CTX NS DEPLOY || [ -n "$BACKEND" ]; do
     NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
     SELECTOR=$(jq -r '.spec.selector.matchLabels // {} | to_entries | map("\(.key)=\(.value)") | join(",")' \
       "$EVIDENCE_DIR/deployment.${CTX//\//_}.$NS.${DEPLOY:?the line of $BACKEND in stop.tsv lacks a field}.json")
     if [ -z "$SELECTOR" ]; then
       printf 'not checked\t%s\t%s\t%s\tno saved selector\n' "$BACKEND" "$CTX" "$NOW"
     elif PODS=$(kubectl get pods --context "$CTX" --namespace "$NS" --selector "$SELECTOR" \
         --field-selector status.phase!=Succeeded,status.phase!=Failed --output name); then
       if [ -z "$PODS" ]; then
         printf 'stopped\t%s\t%s\t%s\n' "$BACKEND" "$CTX" "$NOW"
       else
         printf 'running\t%s\t%s\t%s\t%s\n' "$BACKEND" "$CTX" "$NOW" "${PODS//$'\n'/ }"
       fi | tee -a "$EVIDENCE_DIR/stop-checks.tsv"
     else
       printf 'not checked\t%s\t%s\t%s\tkubectl failed\n' "$BACKEND" "$CTX" "$NOW"
     fi
   done < "$EVIDENCE_DIR/stop.tsv"
   ```

7. Manual: tell each backend's owner and the tenants that use it what stopped
   and why, and what fixed version lets it return.

8. Manual: once a backend runs a fixed version, two people agree to restore
   it, and record both names. Undo its hold from step 4, then scale it back
   to the replica count in its saved definition, or restore its routes.

## Exit check

Every registered backend has a verdict, and every affected or unknown one is
stopped within 30 minutes of `PAGED_AT`. First run step 6 once more, one sync
or polling interval after the hold: it must print a `stopped` line for every
line of `stop.tsv` whose backend's routes were not removed. Then each line
below must print nothing. The first fails if no backend was listed, the
second if a registered backend has no verdict or two, or a verdict names a
backend that is not registered, the third if a verdict line is malformed,
the fourth if an affected or unknown backend is in neither `stop.tsv` nor
`routes-removed.tsv`, the fifth if a line of `routes-removed.tsv` is
malformed, and the last if a line of `stop.tsv` was not `stopped` at its
latest check and its backend's routes were not removed. A missing file makes
a line print an error, which fails it too.

```bash
test -s "$EVIDENCE_DIR/registered-backends.txt" || echo "no registered backend listed"
cut -f 1 "$EVIDENCE_DIR/verdicts.tsv" | sort | comm -3 <(sort -u "$EVIDENCE_DIR/registered-backends.txt") -
awk -F '\t' 'NF != 3 || $2 !~ /^(affected|not-affected|unknown)$/ || $3 == ""' "$EVIDENCE_DIR/verdicts.tsv"
awk -F '\t' '$2 != "not-affected" { print $1 }' "$EVIDENCE_DIR/verdicts.tsv" | sort -u \
  | comm -23 - <(cut -f 1 "$EVIDENCE_DIR/stop.tsv" "$EVIDENCE_DIR/routes-removed.tsv" | sort -u)
awk -F '\t' 'NF != 4 || $1 == "" || $2 == "" || $3 == "" || $4 !~ /^[0-9-]+T[0-9:]+Z$/' "$EVIDENCE_DIR/routes-removed.tsv"
awk -F '\t' 'FILENAME == ARGV[1] { removed[$1] = 1; next } FILENAME == ARGV[2] { last[$2 FS $3] = $1; next } !removed[$1] && last[$1 FS $2] != "stopped" { print "not stopped: " $1 " in " $2 }' \
  "$EVIDENCE_DIR/routes-removed.tsv" "$EVIDENCE_DIR/stop-checks.tsv" "$EVIDENCE_DIR/stop.tsv"
```

This line prints `PAGED_AT` and the time by which every backend in
`stop.tsv` and `routes-removed.tsv` had stopped for good: for each line of
`stop.tsv`, the first `stopped` check after its last `running` one, and for
each route removal, its time. The difference is the measured time: the
target is 30 minutes.

```bash
awk -F '\t' 'FILENAME == ARGV[1] { if ($4 > at) at = $4; next } FILENAME == ARGV[2] { k = $2 FS $3; if ($1 == "running") since[k] = ""; else if ($1 == "stopped" && since[k] == "") since[k] = $4; next } { if (since[$1 FS $2] > at) at = since[$1 FS $2] } END { print "all stopped by " at }' \
  "$EVIDENCE_DIR/routes-removed.tsv" "$EVIDENCE_DIR/stop-checks.tsv" "$EVIDENCE_DIR/stop.tsv" \
  && printf 'paged at %s\n' "$(cat "$EVIDENCE_DIR/paged-at")"
```

## Drill record

Unconfirmed: no drill has run. No drill in the schedule
([Drills](../deployment.md#drills)) exercises this runbook, so its target
stays unconfirmed until one does (`OPS-046`). Record each run below; a miss
changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Listed and stopped after | Target met | Record |
|---|---|---|---|---|---|
