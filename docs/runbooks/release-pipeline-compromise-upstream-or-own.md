# Release-pipeline compromise, upstream or own

> **Today:** the project's own release gate runs (`slsa-provenance.yml`, with
> `tools/ci/release_gate.py`), but it releases only a source archive, and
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

Neither is yet a role in the specification's roles table (`OPS-Q5`).
Release engineering owns the pipeline; platform security owns the fleet.

## Target

Running fleet verified against known-good digests in 1 hour

From the advisory or the mismatch until every running component has been
compared with the known-good digests.

## What stops while it runs

Promotions are frozen. Credentials reachable from an affected artifact are rotated

No build is promoted or released until the exit check passes (`OPS-076`).
Running workloads keep running unless the fleet check finds one that is not
known-good.

## Steps

1. Set the variables for this incident.

   ```bash
   export KNOWN_GOOD=/path/to/known-good-digests.txt   # one sha256:... digest per line, from verified provenance
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

   Manual: write down the advisory or the mismatch, whether the pipeline is
   upstream or your own, and which artifacts and time range it covers.

2. Freeze promotions. For the project's own pipeline, disable the release
   workflow from a clone of the repository, as a maintainer:

   ```bash
   gh workflow disable slsa-provenance.yml
   ```

   Not yet available: a freeze that refuses each promotion and names the
   freeze (`OPS-076`). Instead, for an upstream compromise, freeze promotions
   in your own deployment pipeline by its own means, and tell everyone who can
   promote.

3. Verify the running fleet against the known-good digests. List the image
   digest of every container the cluster reports, init and ephemeral
   containers included, then the ones not on the known-good list. Each
   command runs only if the one before it succeeded, so a failed `kubectl`
   cannot leave an empty list that looks clean, and the last line prints both
   counts: the first must not be 0.

   ```bash
   kubectl get pods --all-namespaces --output json > "$EVIDENCE_DIR/pods.json" \
     && jq -r '.items[].status | (.containerStatuses // []) + (.initContainerStatuses // []) + (.ephemeralContainerStatuses // []) | .[].imageID | select(. != null and . != "") | sub(".*@"; "")' "$EVIDENCE_DIR/pods.json" | sort -u > "$EVIDENCE_DIR/running-digests.txt" \
     && sort -u "$KNOWN_GOOD" | comm -23 "$EVIDENCE_DIR/running-digests.txt" - > "$EVIDENCE_DIR/unknown-digests.txt" \
     && wc -l "$EVIDENCE_DIR/running-digests.txt" "$EVIDENCE_DIR/unknown-digests.txt"
   ```

   Each digest in `unknown-digests.txt` is a running image that is not known
   to be good: find its pods and stop them, or record why it is safe. A
   digest without the `sha256:` of a registry manifest, such as an image
   loaded on a host by hand, is never on the list, so it is listed too. A
   compromised host's kubelet can misreport what it runs, so check a sample
   on the hosts themselves by hashing each container's executable.

   Not yet available: checking components that run outside Kubernetes, such
   as sidecars on virtual machines and hook daemons on workstations
   (`tatarusctl verify release` is planned, not built). Instead, have each
   component's owner compare its running digest with the known-good list and
   record the result.

4. For the project's own pipeline, check a suspect release again with the
   release gate's own two checks. The checks live in `tools/ci/`, which an
   attacker who reached the pipeline could also have changed, so run them
   from a clone checked out at a commit recorded before the suspected
   compromise, such as the commit of the last release that verified. Use the
   full commit hash, not a tag: a tag can be moved. Set that commit, the
   artifact, its attestation, its tag and its commit first. The release's
   commit is the full 40-character hash from its release record, not one
   read from the tag, for the same reason.

   ```bash
   export VERIFIER_COMMIT=0123456789abcdef0123456789abcdef01234567   # recorded before the incident
   export ARTIFACT=/path/to/source.tar.gz PROVENANCE=/path/to/source.tar.gz.intoto.jsonl TAG=v1.2.3
   export COMMIT=89abcdef0123456789abcdef0123456789abcdef            # the release's full commit hash
   git fetch origin main
   git checkout --detach "$VERIFIER_COMMIT"
   git rev-parse HEAD > "$EVIDENCE_DIR/verifier-commit"
   tools/ci/fetch_slsa_verifier.sh "$EVIDENCE_DIR/bin"
   "$EVIDENCE_DIR/bin/slsa-verifier" verify-artifact "$ARTIFACT" --provenance-path "$PROVENANCE" \
     --source-uri github.com/aisecnomad/Nexus-TatarusGate --source-tag "$TAG" \
     --builder-id https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.1.0
   python3 -I tools/ci/release_gate.py --provenance "$PROVENANCE" --artifact "$ARTIFACT" --tag "$TAG" --commit "$COMMIT"
   tools/ci/release_on_main.sh "$COMMIT" true
   ```

   The builder identity is the one pinned in `tools/ci/release.lock`. Each
   command must pass; `release_on_main.sh` prints `REFUSED` and exits 1 for a
   release that `main` does not contain.

5. Not yet available: listing the credentials an affected artifact could
   reach from a release credential inventory (`OPS-077`). Instead, list them
   by hand: the secrets its workflows and pods are given, the tokens its
   service accounts can obtain, and anything it could read on its hosts.
   Rotate each one, and record its new issue time, which must be later than
   the start of this runbook.

6. Manual: once the exit check passes, unfreeze: release engineering and
   platform security both agree, record both names, and re-enable the
   release workflow with `gh workflow enable slsa-provenance.yml`.

## Exit check

- `unknown-digests.txt` is empty, or every digest in it is stopped or
  recorded as safe, within 1 hour of the start.
- Every component outside Kubernetes has a recorded digest check.
- Every credential on the list from step 5 has an issue time later than the
  start.
- For the project's own pipeline, the suspect release passed or was refused by
  every check in step 4, with the output kept.

## Drill record

Unconfirmed: no drill has run. The release-pipeline compromise drill, twice a
year ([Drills](../deployment.md#drills)), proves that a build from the wrong
source is refused at release and at admission. The release workflow's own
refusal drills run on every run of it, but they do not measure this
runbook's target. Record each run below (`OPS-046`); a miss changes the steps
or the target (`OPS-047`).

| Date | Where | Run by | Fleet verified after | Target met | Record |
|---|---|---|---|---|---|
