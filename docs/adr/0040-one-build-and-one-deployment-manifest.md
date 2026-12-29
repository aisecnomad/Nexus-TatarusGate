# 0040. One build for every artifact, and one manifest for a deployment

Status: Proposed.

## Context

The release path signs five programs that `build_candidate.py` compiles one by
one. The image that the chart installs held other bytes. `build.sh` compiled
the five in one Cargo call, which unifies the features of their dependencies:
`tatarus-wald`, for example, got features of `serde_json`, `base64` and
`futures-util` that it does not ask for. That build also left out the path
mapping. An observation on a cluster described programs that no release would
sign.

Every capture names its deployment by `deployment_sha256`, the digest of a file
whose content nobody had defined. The cluster record showed separate machines
and said nothing about the images they ran.

## Decision

1. **One recipe compiles the programs.** `build.sh` takes them from a finished
   `build_candidate.py` candidate, or builds that candidate first.
   `build-image.sh` builds no image unless each program equals the candidate's
   `inventory.json`. `manifest.py` reads the programs back from the finished
   image. `distribution.json` records their digests and the image of every
   container that a qualified deployment runs. That leaves out the approval
   verifier and the scheduled reconciliation, which such a deployment keeps
   off. The inventory retains the stock Envoy index and selects its
   Linux amd64 manifest for the chart, the scan and the cluster comparison.
2. **Both CI jobs use the same files.** The distribution job retains the
   programs in the artifact that the daily workflow signs. The rehearsal job
   waits for it and packages those files.
3. **The deployment manifest is derived.** `deployment_manifest.py` writes it
   from the image inventory, the values of the Helm release and the node list.
   It holds the release name and namespace, the Kubernetes version, the digests
   of the chart and of the inventory, and the values, which include the
   trust-root and WAL access digests. The same deployment gives the same bytes.
4. **A renewal keeps the candidate.** The manifest leaves out Pod UIDs,
   certificates, every value that names a Secret or a ConfigMap, and
   `inputRevision`. Any other change makes another candidate.
5. **The cluster has to show the manifest.** The checker compares every
   container in the namespace of the release with the inventory, by the digest
   that its node reports. It refuses a changed, missing or unlisted container
   and one without a digest. It also compares the Kubernetes version and the
   pins and adapter setting that the programs were started with, and it
   refuses a manifest that switches on the approval verifier or the scheduled
   reconciliation.
6. **The release review joins both ends.** It refuses a candidate whose
   deployed image holds other programs than the signed ones.

## Consequences

- The rehearsal job now waits for the distribution job. In run 52461498026 they
  took 34 and 16 minutes side by side, 6 of the 16 in a `build.sh` that
  compiled. One after the other they should need about 45 minutes.
- The signed artifact grows by the five programs.
- A local `build.sh` needs a clean clone of the canonical repository and
  compiles for about 15 minutes, unless it is given a candidate.
- A container that the chart gains must be listed in `manifest.py`, unless it
  belongs to one of those two parts. The chart test fails otherwise.
- A container that an overlay adds is refused. Armed security adapters need
  OPA and the receipt ledger inside the processor's Pod, and the chart has
  neither, so such a deployment cannot be qualified yet, in either profile
  (limit QL-4). That also closes, for now, the approval pilot that
  [ADR 0035](0035-pre-release-1a-test-environment-qualification.md) allows for
  the write cases.
- The manifest does not cover the documents staged in Secrets and ConfigMaps
  (limit QL-3).

## Alternatives

- **Sign the programs of the joint build.** The release workflow, the rebuild
  by a second builder and the inventory of each program all use the recipe for
  one program at a time.
- **Use the rendered chart as the manifest.** It names every Secret, so each
  renewal would make another candidate, and thirty days of drills would start
  again.
- **Compile again in the rehearsal job and compare.** The two jobs could stay
  side by side. Every run would then compile the programs a third time, and the
  rehearsal would run other files than the ones that are kept and signed.
