# Release-pipeline compromise, upstream or own

> **Today:** the project's own release gate runs (`slsa-provenance.yml`, with
> `tools/ci/release_gate.py`), but it only attests a source archive, which it
> keeps as a CI artifact for 7 days and does not publish.
> `tatarusctl verify release`, a promotion freeze and a release credential
> inventory are not built ([Read this first](README.md#read-this-first)). The
> fleet check below compares the image digests the cluster reports with a
> known-good list.

## Trigger

An advisory, or a provenance mismatch

Upstream: an advisory that a component, base image, builder or action you
consume was built from the wrong source or tampered with. Own: the release
gate refuses an attestation, or a running artifact's digest does not match
its provenance. The release workflow fails on a refusal; nothing else raises
an alert yet.

## Owner

Release engineering and platform security

Release engineering is not yet a role in the specification's roles table
(`OPS-Q5`); platform security is its Platform security on-call. Release
engineering owns the pipeline; platform security owns the fleet.

## Target

Running fleet verified against known-good digests in 1 hour

From `PAGED_AT` until every running component has been compared with the
known-good digests. Nothing pages for an advisory or a mismatch yet (see
Trigger), so unless a page fired, `PAGED_AT` is the time someone decided to
start this runbook, as the index says of a runbook that a decision starts
([Before you run a command](README.md#before-you-run-a-command)).

## What stops while it runs

Promotions are frozen. Credentials reachable from an affected artifact are rotated

No build is promoted or released until the exit check passes (`OPS-076`).
Running workloads keep running unless the fleet check finds one that is not
known-good.

## Steps

1. Record when work starts. The target runs from `PAGED_AT` (see Target),
   not from this step. Run again, the block keeps the time it wrote first.

   ```bash
   [ -s "${EVIDENCE_DIR:?run the setup in README.md first}/started-at" ] || date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

   Step 3 compares the fleet with a known-good list: one image digest per
   line, the manifest digest a registry reports for each image, the part
   after `@` in `image@sha256:...`. For an image built for several
   platforms, list both the digest of its index and the digest of each
   platform's manifest: a node reports the digest it pulled the image by,
   which for a tag is usually the index's. Step 3 skips blank lines, and
   prints any other line that is not a digest and stops. Build the list only
   from provenance you still trust: none from a builder, action or base image
   that the advisory names, and none from a build that finished after the
   earliest time the compromise could have begun.

   Manual: write down the advisory or the mismatch and when it arrived or was
   seen, whether the pipeline is upstream or your own, which artifacts and
   time range it covers, the earliest time the compromise could have begun,
   and where the known-good list came from and which builds it covers.

2. Freeze promotions. For the project's own pipeline, disable the release
   workflow, as a maintainer, and check that GitHub reports it disabled. Then
   cancel each run of it that has not finished: disabling a workflow stops
   new runs, not those already queued or running. The list of runs is kept,
   because step 4 checks every run created since the compromise could have
   begun.

   ```bash
   gh workflow disable slsa-provenance.yml --repo aisecnomad/Nexus-TatarusGate
   gh api repos/aisecnomad/Nexus-TatarusGate/actions/workflows/slsa-provenance.yml --jq .state > "${EVIDENCE_DIR:?}/freeze-state" \
     && grep -x disabled_manually "$EVIDENCE_DIR/freeze-state" || echo "NOT FROZEN: the release workflow is not disabled" >&2
   gh run list --workflow slsa-provenance.yml --all --limit 100 --repo aisecnomad/Nexus-TatarusGate \
     --json databaseId,status,conclusion,event,headBranch,headSha,createdAt,url > "${EVIDENCE_DIR:?}/release-runs.json.part" \
     && mv "$EVIDENCE_DIR/release-runs.json.part" "$EVIDENCE_DIR/release-runs.json" \
     && jq -r '"\(length) runs listed, the oldest created \(map(.createdAt) | min)"' "$EVIDENCE_DIR/release-runs.json" \
     && { jq -r '.[] | select(.status != "completed") | .databaseId' "$EVIDENCE_DIR/release-runs.json" \
          | while read -r id; do gh run cancel "$id" --repo aisecnomad/Nexus-TatarusGate; done; true; } \
     || echo "RUNS NOT LISTED: nothing was cancelled; run this block again" >&2
   ```

   The second command must print `disabled_manually`. The third prints how
   many runs it listed and when the oldest was created, then cancels from
   that listing; `gh` reports a cancel that fails. If the oldest run is not
   earlier than the earliest time the compromise could have begun, raise
   `--limit` and run the block again. `--all` makes `gh` include disabled
   workflows when it looks one up by name; here the workflow is named by its
   file, and the flag does no harm.

   Save each run's archive and attestation now. The generator keeps a run's
   attestation for 5 days, and the workflow keeps its archive for 7, or less
   where the repository keeps artifacts for less, so some may expire while
   steps 3 and 4 run. The block below saves both for every run of the last
   8 days, each in an `artifacts-` directory named for the run; run again,
   it skips the runs it has saved. A run reported as not saved has none
   left, or the download failed: `gh`'s error above the report says which.

   ```bash
   jq -r --arg since "$(date -u -d '8 days ago' +%Y-%m-%dT%H:%M:%SZ)" '.[] | select(.createdAt >= $since) | .databaseId' "${EVIDENCE_DIR:?}/release-runs.json" \
     | while read -r id; do
         [ -d "$EVIDENCE_DIR/artifacts-$id" ] && continue
         part=$(mktemp -d "$EVIDENCE_DIR/artifacts-$id.part-XXXXXX") \
           && gh run download "$id" --repo aisecnomad/Nexus-TatarusGate --dir "$part" \
           && mv "$part" "$EVIDENCE_DIR/artifacts-$id" \
           || echo "ARTIFACTS NOT SAVED: run $id" >&2
       done
   ```

   Manual: if the compromise used an identity that can write to the
   repository, such as a maintainer's account or a token, have a repository
   administrator remove that access now: with it, the workflow can be enabled
   again.

   Not yet available: a freeze that refuses each promotion and names the
   freeze (`OPS-076`). Instead, for an upstream compromise, freeze promotions
   in your own deployment pipeline by its own means, and tell everyone who can
   promote.

3. Verify the running fleet against the known-good digests, one cluster at a
   time: for each cluster in the fleet, run both blocks below, in order, with
   that cluster's kubectl context, before you move to the next cluster. The
   first lists every container the cluster reports, init and ephemeral
   containers included, with its namespace, pod, node and image digest, then
   the digests that are not on the known-good list. Each command runs only
   if the one before it succeeded, and an empty listing counts as a failure,
   so a failed `kubectl` or a known-good list with a line that is not a
   digest prints `FLEET NOT LISTED` instead of leaving a list that looks
   clean. Each run writes a new directory, so an earlier listing is kept, and
   adds a line to `fleet-check.log` with the cluster's context, its API
   server and both counts.

   ```bash
   export KNOWN_GOOD=/path/to/known-good-digests.txt   # the list that step 1 describes
   export KUBE_CONTEXT=prod-eu-1                       # the kubectl context of one cluster in the fleet
   : "${EVIDENCE_DIR:?run the setup in README.md first}" "${KUBE_CONTEXT:?}" "${KNOWN_GOOD:?}" \
     && FLEET_DIR=$(mktemp -d "$EVIDENCE_DIR/fleet-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX") \
     && printf '%s\n' "$KUBE_CONTEXT" > "$FLEET_DIR/context" \
     && tr -d '\r' < "$KNOWN_GOOD" | sed '/^[[:space:]]*$/d' | sort -u > "$FLEET_DIR/known-good.txt" && test -s "$FLEET_DIR/known-good.txt" \
     && ! LC_ALL=C grep -v -x -E 'sha256:[0-9a-f]{64}' "$FLEET_DIR/known-good.txt" \
     && kubectl config view --minify --context "$KUBE_CONTEXT" --output jsonpath='{.clusters[0].cluster.server}' > "$FLEET_DIR/server" \
     && kubectl get pods --all-namespaces --context "$KUBE_CONTEXT" --output json > "$FLEET_DIR/pods.json" \
     && jq -r '.items[] | .metadata as $m | .spec.nodeName as $node | (.status.containerStatuses // []) + (.status.initContainerStatuses // []) + (.status.ephemeralContainerStatuses // []) | .[] | [$m.namespace, $m.name, .name, ($node // ""), ((.imageID // "") | sub(".*@"; "")), .image, (.imageID // ""), (.restartCount // 0)] | @tsv' "$FLEET_DIR/pods.json" > "$FLEET_DIR/containers.tsv" \
     && cut -f 5 "$FLEET_DIR/containers.tsv" | sed '/^$/d' | sort -u > "$FLEET_DIR/running-digests.txt" \
     && test -s "$FLEET_DIR/running-digests.txt" \
     && comm -23 "$FLEET_DIR/running-digests.txt" "$FLEET_DIR/known-good.txt" > "$FLEET_DIR/unknown-digests.txt" \
     && echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) context $KUBE_CONTEXT, server $(cat "$FLEET_DIR/server"): $(wc -l < "$FLEET_DIR/running-digests.txt") digests, $(wc -l < "$FLEET_DIR/unknown-digests.txt") not known-good, in $FLEET_DIR" | tee -a "$EVIDENCE_DIR/fleet-check.log" \
     || echo "FLEET NOT LISTED: fix the error above and run this step again" >&2
   ```

   Each digest in `unknown-digests.txt` is a running image that is not known
   to be good. A digest without the `sha256:` of a registry manifest, such as
   an image loaded on a host by hand, is never on the list, so it is listed
   too. An image you know can be listed when the node reports its index and
   the list holds only its platforms' manifests, or the other way round:
   look the digest up in the registry, under the full image ID in column 7
   of `containers.tsv`, before you record it as safe. The second block lists
   the containers that run one, then saves the logs of every container in
   their pods, one file each, and of the instance before the last restart of
   a container that has restarted, so that the logs are kept once the pods
   stop. A log it could not save is reported, with the reason in the file
   beside it. `pods.json` already holds each pod's definition.

   ```bash
   awk -F '\t' 'NR == FNR { unknown[$0] = 1; next } unknown[$5]' "${FLEET_DIR:?run the listing above first}/unknown-digests.txt" "$FLEET_DIR/containers.tsv" | tee "$FLEET_DIR/unknown-containers.tsv"
   awk -F '\t' 'NR == FNR { pod[$1 FS $2] = 1; next } ($1 FS $2) in pod { print $1 FS $2 FS $3 FS $8 }' "${FLEET_DIR:?}/unknown-containers.tsv" "$FLEET_DIR/containers.tsv" \
     | while IFS=$'\t' read -r ns pod container restarts; do
         f="$FLEET_DIR/logs/$ns/$pod/$container"
         mkdir -p "$FLEET_DIR/logs/$ns/$pod" \
           && kubectl logs "$pod" --namespace "$ns" --container "$container" --context "${KUBE_CONTEXT:?}" --timestamps > "$f.log" 2> "$f.err" \
           || echo "LOGS NOT SAVED: $ns $pod $container" >&2
         [ "$restarts" = 0 ] \
           || kubectl logs "$pod" --namespace "$ns" --container "$container" --context "$KUBE_CONTEXT" --timestamps --previous > "$f.previous.log" 2> "$f.previous.err" \
           || echo "PREVIOUS LOGS NOT SAVED: $ns $pod $container" >&2
       done
   ```

   Manual: decide with platform security whether each container in
   `unknown-containers.tsv` is safe, and record why when it is. For one that
   is not, have its image copied, by the digest in `unknown-containers.tsv`,
   to a registry the attacker cannot write: once nothing runs the image, a
   node may delete its copy, and an attacker who can write the registry can
   delete that one. Stopping its workload deletes its pods, with their files
   and memory. Where platform security wants those, isolate the pod first, as
   step 3 of
   [Suspected compromise of an enforcement point](suspected-compromise-of-an-enforcement-point.md#steps)
   isolates a node: that takes the pod out of its workload, so it keeps
   running for examination after the workload stops.

   Stop a workload by scaling it to zero with the block below, which saves
   its definition first and records the stop in `stopped.tsv`; scaling it up
   again undoes it. `pods.json` names only a pod's immediate owner. For a
   ReplicaSet, stop the Deployment that owns it, because the Deployment would
   scale the ReplicaSet up again;
   `kubectl get replicaset NAME --namespace NS --context "$KUBE_CONTEXT" --output jsonpath='{.metadata.ownerReferences[*].name}'`
   names it.

   ```bash
   export STOP_NAMESPACE=shop                 # the namespace of a workload that runs a container found not safe
   export STOP_WORKLOAD=deployment/checkout   # that workload, as deployment/NAME or statefulset/NAME
   f=$(mktemp "${FLEET_DIR:?run the listing above first}/workload-XXXXXX") \
     && kubectl get "${STOP_WORKLOAD:?}" --namespace "${STOP_NAMESPACE:?}" --context "${KUBE_CONTEXT:?}" --output yaml > "$f" \
     && kubectl scale "$STOP_WORKLOAD" --namespace "$STOP_NAMESPACE" --context "$KUBE_CONTEXT" --replicas=0 \
     && printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$KUBE_CONTEXT" "$STOP_NAMESPACE" "$STOP_WORKLOAD" "$f" | tee -a "$EVIDENCE_DIR/stopped.tsv" \
     || echo "NOT STOPPED: $STOP_WORKLOAD in $STOP_NAMESPACE" >&2
   ```

   Manual: stop any other kind of workload by hand, after saving its
   definition, and add a line for it to `stopped.tsv` in the same form. A
   DaemonSet cannot be scaled: give it a node selector that no node matches.
   Suspend a CronJob, and each Job it started, by setting `spec.suspend` to
   true. Pause first whatever would start a stopped workload again, such as a
   GitOps controller that syncs it or an autoscaler that scales up from zero.
   Deleting a pod that has an owner does not stop it, because the owner
   starts it again from the same image; delete only a pod that has none, once
   its logs are saved, with platform security's approval. A container of a
   component the platform itself runs, such as one in `kube-system`, is
   recorded and escalated to that component's owner instead, because
   stopping it can take the cluster down; if its owner does not find it safe,
   the incident commander decides how to contain it, such as by isolating its
   hosts as below. Then run the listing again: what you stopped must be gone
   from it.

   A compromised host's kubelet can misreport what it runs. Manual: on a
   sample of hosts, and on every host named in `unknown-containers.tsv`, list
   the image digest of each running container with the container runtime's
   own tool, such as `crictl ps` and `crictl inspect` on a containerd host,
   and compare them with the known-good list. That check goes around the
   kubelet but not around a compromised runtime, so treat a host whose answer
   differs from the cluster's as compromised. Cordon it, cut it off at the
   network layer (its cloud security group or a host firewall), snapshot its
   disk, and its memory where the platform allows, and record which pods ran
   on it. Only then, with platform security's approval, drain it, or delete
   its node object if it can no longer reach the cluster, and rebuild it from
   a known-good image rather than trust its tools: draining deletes its pods,
   and with them their containers' files, `emptyDir` volumes and logs.

   Not yet available: checking components that run outside Kubernetes, such
   as sidecars on virtual machines and hook daemons on workstations
   (`tatarusctl verify release` is planned, not built). Instead, have each
   component's owner compare its running digest with the known-good list and
   record the result.

4. For the project's own pipeline, check each suspect release again with the
   release workflow's own three checks: `slsa-verifier` and `release_gate.py`,
   the two halves of the release gate, and `release_on_main.sh`, the release
   condition. A suspect release is a run in `release-runs.json` (step 2)
   whose `event` is `push`, a tag push, created since the compromise could
   have begun. A run dispatched by hand is not a release: `release_gate.py`
   refuses any event but a push, and so does the workflow's own gate. The
   block stops on such a run with the reason; record it as not a release.
   The checks live in `tools/ci/`, which an attacker who reached the pipeline
   could also have changed, so they are taken from a commit recorded before
   the suspected compromise: the newest commit of `main` you still trust, by
   its full hash, because a tag or a branch can be moved. That commit must
   contain `b09899f`, from 6 December 2026, the first whose
   `release_gate.py` takes `--commit`; the block stops on an older one. If
   the compromise could have begun before `b09899f`, no older gate can stand
   in, because before it `release_gate.py` reads no Sigstore bundle, the form
   the pinned generator writes. Release engineering then reviews
   `git diff <the newest commit you trust> b09899f -- tools/ci`, and if they
   can account for every change in it, `b09899f` is a commit you trust:
   record the review in `$EVIDENCE_DIR`, and use its full hash.

   Run it on the machine that ran step 2, which saved the archive and the
   attestation it checks, from the root of a fresh clone of the repository,
   made for this step, whose `origin` is the repository itself, not a fork.
   The host needs Linux x86_64, `bash`, `git`, `gh`, `jq`, `curl`,
   `sha256sum`, `tar` and `python3`, and outbound HTTPS to GitHub, including
   `api.github.com` and the hosts it sends downloads to, and to the public
   Sigstore services that `slsa-verifier` contacts to check the signature.
   Where outbound traffic is restricted, try steps 2 and 4 from that host in
   a drill before an incident needs them. The block runs in a subshell, so
   your shell keeps its variables. The subshell stops at the first preparing
   command that fails, so nothing runs after a failed fetch or a download
   whose hash does not match; then all three checks run, and each records
   its result. It fetches the clone's full history, so the release condition
   does not misread a shallow clone. It copies `tools/ci` out of the trusted
   commit with `git archive`, which reads the commit from Git's object store,
   so edits in your working copy cannot change what runs. A clone's own
   settings can still change what Git reads, through replacement refs and
   attribute files: that is why the clone is fresh, and the block also turns
   replacement refs off. It takes the release's tag and commit from the run's
   record, never from the attestation, and checks the copies that step 2
   saved. Each run writes a new `release-check-*` directory, with the
   verifier downloaded into it afresh.

   ```bash
   export RUN_ID=12345678901                                         # a suspect run's databaseId, from release-runs.json
   export VERIFIER_COMMIT=0123456789abcdef0123456789abcdef01234567   # a main commit recorded before the compromise
   ( set -euo pipefail
     export GIT_NO_REPLACE_OBJECTS=1
     stop() { echo "step 4 stopped: $*" >&2; exit 2; }
     [[ ${RUN_ID:-} =~ ^[0-9]+$ && ${VERIFIER_COMMIT:-} =~ ^[0-9a-f]{40}$ ]] \
       || stop "RUN_ID must be a run's number, and VERIFIER_COMMIT a full 40-hex commit"
     repo=aisecnomad/Nexus-TatarusGate
     saved="${EVIDENCE_DIR:?run the setup in README.md first}/artifacts-$RUN_ID"
     out="$EVIDENCE_DIR/release-check-$RUN_ID-$(date -u +%Y%m%dT%H%M%SZ)"
     mkdir "$out"
     gh run view "$RUN_ID" --repo "$repo" --json databaseId,event,headBranch,headSha,status,conclusion,createdAt,url > "$out/run.json"
     event=$(jq -r .event "$out/run.json")
     tag=$(jq -r .headBranch "$out/run.json")
     commit=$(jq -r .headSha "$out/run.json")
     [[ $event == push ]] && [[ $tag == v?* ]] || stop "run $RUN_ID is a $event run on $tag, not a tag push: record it as not a release"
     [[ $commit =~ ^[0-9a-f]{40}$ ]] || stop "the run's record has no full commit hash"
     archive="$saved/source.tar.gz/source.tar.gz" attestation="$saved/source.tar.gz.intoto.jsonl/source.tar.gz.intoto.jsonl"
     [ -d "$saved" ] || stop "step 2 saved nothing for run $RUN_ID: if the run is less than 8 days old, run step 2's last block again; if it is older, or gh finds nothing, record the release as not verifiable"
     [ -s "$archive" ] && [ -s "$attestation" ] \
       || stop "run $RUN_ID had no archive or no attestation left when step 2 saved it: record the release as not verifiable"
     [ "$(git rev-parse --is-shallow-repository)" = false ] || git fetch --unshallow origin
     git fetch origin main
     git rev-parse --verify "$VERIFIER_COMMIT^{commit}" > "$out/verifier-commit" || stop "VERIFIER_COMMIT is not a commit in this clone"
     git merge-base --is-ancestor "$VERIFIER_COMMIT" origin/main || stop "VERIFIER_COMMIT is not on main"
     git merge-base --is-ancestor b09899f05e2510b60fee72e8e065fedbd9436fb5 "$VERIFIER_COMMIT" \
       || stop "VERIFIER_COMMIT does not contain b09899f, so its release_gate.py cannot take --commit"
     git archive "$VERIFIER_COMMIT" tools/ci | tar -x -C "$out"
     "$out/tools/ci/fetch_slsa_verifier.sh" "$out/bin"
     source "$out/tools/ci/read_lock.sh"
     read_lock "$out/tools/ci/release.lock" RELEASE_
     check() { local name=$1 status=0; shift; "$@" 2>&1 | tee "$out/$name.out" || status=$?; echo "$name: exit $status" | tee -a "$out/results.txt"; }
     check slsa-verifier "$out/bin/slsa-verifier" verify-artifact "$archive" --provenance-path "$attestation" \
       --source-uri "github.com/$RELEASE_SOURCE_REPOSITORY" --source-tag "$tag" --builder-id "$RELEASE_BUILDER_ID"
     check release-gate python3 -I "$out/tools/ci/release_gate.py" --provenance "$attestation" --artifact "$archive" \
       --tag "$tag" --commit "$commit"
     if git cat-file -e "$commit^{commit}" 2>/dev/null || git fetch origin "$commit"; then
       git diff "$VERIFIER_COMMIT" "$commit" -- tools/ci .github/workflows/slsa-provenance.yml > "$out/release-path.diff"
       check release-on-main "$out/tools/ci/release_on_main.sh" "$commit" true
     else
       echo "release-on-main: refused without running: main, fetched in full above, does not contain $commit, and origin does not serve it" | tee -a "$out/results.txt"
     fi
     echo "step 4 complete: $out"
   )
   ```

   The source and builder that `slsa-verifier` checks are read from
   `release.lock` at the trusted commit, as the workflow reads them. Each
   check prints its exit status, and its output is kept beside it in the
   directory. 0 is a pass and 1 a refusal. For `release_gate.py` and
   `release_on_main.sh`, 2 means the check could not run: fix the cause and
   run the block again, because it is neither a pass nor a refusal. For
   `slsa-verifier`, read the reason before you call a failure a refusal: a
   network error or an unreachable Sigstore service means it could not run.
   The release condition needs the release's commit. When main, fetched in
   full, does not contain it and origin no longer serves it, the commit is
   not on main, so `results.txt` records the release condition's refusal
   without running the script. If the block stops, nothing was checked:
   `step 4 complete` is its last line only when every check has a result.
   Two stops are outcomes to record rather than causes to fix: a run that is
   not a tag push is not a release, and a release whose archive or
   attestation step 2 could not save is not verifiable, whether they expired
   or the run never made them; `run.json` gives the run's conclusion.

   A pass shows that the release came from the pinned builder, repository
   and tag, at a commit main contains. It does not clear a release built in
   the compromise window: a compromised builder, or a commit the attacker
   pushed to main, passes too. Before you read a refusal as tampering, read
   `release-path.diff`. It shows how `tools/ci` and the release workflow
   differ between the trusted commit and the release's commit. A change to a
   value in `release.lock` that a reviewed pull request made explains a
   refusal of that value, and a refusal that says only that the tag is not
   of the form `vMAJOR.MINOR.PATCH` means the run was for a tag that the
   workflow's own gate refuses too, so it was never a release. Any other
   change to the release path is itself evidence. A release that a check
   refused, with nothing in the diff to explain it, is compromised: keep the
   freeze, and check that no image built from its source is on the
   known-good list; if one is, take it off and run step 3 again.

5. Not yet available: listing the credentials an affected artifact could
   reach from a release credential inventory (`OPS-077`). Instead, list them
   by hand: the secrets its workflows and pods are given, the tokens its
   service accounts can obtain, and anything it could read on its hosts.
   Rotate them once step 2 is done, the identity the compromise used has
   lost its access, and every workload that step 3 found not safe is
   stopped, so that no new value reaches the attacker or an affected
   artifact: a Secret mounted as a volume is updated in pods that still run.
   For each one, issue a new value and record its issue time, which must be
   later than the start of this runbook. Once everything that uses it has the
   new value, revoke or disable the previous value, which cannot be undone,
   with platform security's approval. For a credential known to have been
   used or copied by the attacker, platform security can approve revoking
   the previous value at once, before everything has the new one, and
   accept the outage that causes. Keep proof in `$EVIDENCE_DIR` that the
   previous value is refused: the refused response with the credential's
   identifier or fingerprint, never its value, or the issuer's record that it
   is revoked.

6. Manual: once the exit check passes, unfreeze: release engineering and
   platform security both agree, record both names, and re-enable the
   release workflow with
   `gh workflow enable slsa-provenance.yml --repo aisecnomad/Nexus-TatarusGate`.

## Exit check

The exit check reads what every step wrote. If step 3 ran on another
machine than steps 2 and 4, copy `fleet-check.log`, `stopped.tsv` and each
`fleet-*` directory into this `EVIDENCE_DIR` first.

- For every cluster in the fleet, its last line in `fleet-check.log` was
  written after the last stop that `stopped.tsv` records for that cluster's
  context, and counts more than 0 digests. Every digest in that listing's
  `unknown-digests.txt` is recorded as safe, by platform security or, for a
  platform component, by its owner; or, for a platform component its owner
  did not find safe, as contained in the way the incident commander decided.
- Every component outside Kubernetes has a recorded digest check.
- The block below, run now, prints `FROZEN`: the release workflow is
  disabled and no run of it is unfinished. It also lists the runs created
  since step 2's listing. If there are any, run step 2 again, so that its
  listing and saved files include them, and check each with step 4.
- Every credential on the list from step 5 has an issue time later than the
  time in `started-at`, and its previous value is refused, with the proof
  kept.
- For the project's own pipeline, each suspect release passed every check in
  step 4 or was refused by at least one, with each check's output kept in its
  `release-check-*` directory; a check that could not run was fixed and run
  again. A run that is not a tag push is recorded as not a release, and a
  release whose archive or attestation step 2 could not save is recorded as
  not verifiable.

```bash
d=$(mktemp -d "${EVIDENCE_DIR:?}/exit-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX") \
  && gh api repos/aisecnomad/Nexus-TatarusGate/actions/workflows/slsa-provenance.yml --jq .state > "$d/freeze-state" \
  && gh run list --workflow slsa-provenance.yml --all --limit 100 --repo aisecnomad/Nexus-TatarusGate \
       --json databaseId,status,conclusion,event,headBranch,headSha,createdAt,url > "$d/release-runs.json" \
  && grep -qx disabled_manually "$d/freeze-state" \
  && jq -e 'length > 0 and all(.status == "completed")' "$d/release-runs.json" > /dev/null \
  && jq -r --slurpfile listed "$EVIDENCE_DIR/release-runs.json" '[.[].databaseId] - [$listed[0][].databaseId] | "runs created since step 2: \(length) \(map(tostring) | join(" "))"' "$d/release-runs.json" \
  && echo "FROZEN: the release workflow is disabled and no run of it is unfinished, in $d" \
  || echo "NOT SHOWN FROZEN: read the files in $d" >&2
```

Record how long after `PAGED_AT`, the time in `paged-at`, the last of the
first bullet's lines in `fleet-check.log` was written. Over 1 hour misses
the target: record the miss, so that the steps or the target are changed
(`OPS-047`). A miss does not hold the freeze; the conditions above do.

## Drill record

Unconfirmed: no drill has run. The release-pipeline compromise drill, twice a
year ([Drills](../deployment.md#drills)), proves that a build from the wrong
source is refused at release and at admission. The release workflow's own
refusal drills run on every run of it, but they do not measure this
runbook's target. Record each run below, timed from `paged-at` (`OPS-046`); a
miss changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Fleet verified after | Target met | Record |
|---|---|---|---|---|---|
