# Pre-Release 1a engineering verification, 17 December 2026

The Linux amd64 distribution at [`fb040fe`](https://github.com/aisecnomad/Nexus-TatarusGate/commit/fb040feb9005b8b1c9dfe5bc96f4842d1ce52315) was reproduced on a separate Debian 13 builder. **All 14 distribution files matched byte for byte.** This result applies only to that source and toolchain. The [PR](https://github.com/aisecnomad/Nexus-TatarusGate/pull/451) also contains later changes. Each new revision needs its own build and evidence.

| Record | Observed result |
| --- | --- |
| [Debian 13 reproduction](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/50085402212) | The runner compiled the five binaries offline, checked the reference checksum list, loaded the OCI archive, installed and removed the Debian package, and read through the connector before and after a store restart. |
| [Ubuntu 24.04 comparison](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/50081748577) | The chart, license and Cedar floor matched. All five executable hashes differed. The source tree and lockfile were identical. The specific cause of the binary differences is unresolved. |
| [Local checks](https://github.com/aisecnomad/Nexus-TatarusGate/tree/27cec87e7673df33e6796a74aa2fd3afdda00541/engineering-review) | 5,290 Rust tests passed, 0 failed and 70 were ignored by default. Separate runs passed 22 of the ignored cases. 48 remained unrun. The chart passed 11 tests and 112 rendered resources validated against Kubernetes 1.33 schemas. |
| [Release 1a claims](https://github.com/aisecnomad/Nexus-TatarusGate/blob/27cec87e7673df33e6796a74aa2fd3afdda00541/engineering-review/reports/claims.json) | The local and Ubuntu reports map the same 48 distinct Rust cases to RC-1 through RC-10. The cases overlap with other test runs. The acceptance register had no candidate and **0 of 10 deployment claims accepted**. |

The [machine-readable comparison](fb040fe.json) lists file hashes, archive digests, source identifiers and expiry times. The [reference evidence ZIP](https://github.com/aisecnomad/Nexus-TatarusGate/raw/27cec87e7673df33e6796a74aa2fd3afdda00541/engineering-review/pre-release-1a-verification.zip) contains the reports and chart without the executable payloads.

## Verify the Debian build

Sign in to GitHub and download the [engineering build](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/50085402212/artifacts/17131363901) and [matching reports](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/50085402212/artifacts/17131479077) before 24 December 2026 at 15:21 UTC. The build contains the OCI image, Helm chart, Debian package, binary archive and five prebuilt executables. These are unsigned engineering artifacts. Their checksums identify the bytes and do not authenticate a publisher.

From a trusted checkout of the original commit, run the following with Python 3.12 and the GitHub CLI. The inner tarball preserves the executable modes.

```sh
set -eu
revision=fb040feb9005b8b1c9dfe5bc96f4842d1ce52315
test "$(git rev-parse HEAD)" = "$revision"
out="$(mktemp -d)"
gh run download 50085402212 -R aisecnomad/Nexus-TatarusGate \
  -n pre-release-1a-fb040fe-debian13 -D "$out"
(
  cd "$out"
  sha256sum --check --strict REBUILD.sha256
  tar -xzf pre-release-1a-fb040fe-debian13.tar.gz
)
python3 -I -B tools/ci/engineering_distribution.py verify "$out/dist" \
  --revision "$revision" \
  --sha256 e62c68b5bcc66314330c8c48794808a4f3815be4a1a181a9b9de367872c066c1
```

After expiry, use the original [build instructions](https://github.com/aisecnomad/Nexus-TatarusGate/blob/fb040feb9005b8b1c9dfe5bc96f4842d1ce52315/docs/how-to/build-pre-release-1a.md) for a fresh comparison. Report the environment, commands, digests and any differences on [PR #451](https://github.com/aisecnomad/Nexus-TatarusGate/pull/451) under the [Ledger review request](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7810818126).

The standalone chart serves reads. The approved write exercise uses an embedded host. Independent review, signing, deployment evidence, the full RC-6 rolling window and paired RC-10 measurements remain separate [release requirements](../release-contract.md).
