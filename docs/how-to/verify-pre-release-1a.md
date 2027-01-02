# Verify a signed Pre-Release 1a build

The [signing workflow](../../.github/workflows/pre-release-1a-signatures.yml)
builds the engineering distribution from `main`, rehearses it on a three-node
cluster, and signs one checksum file that names every file it retains. It runs
once a day and on demand.

The signing job keeps an unverified handoff for one day. The documented signature artifact is published only after the verify job checks the signature, the provenance, and every retained file. Download `pre-release-1a-signatures-$COMMIT`, not the handoff.

A signature published before the rehearsal receipt bound the scan and recovery files remains verifiable: verification checks the signed checksum list, and it checks the receipt binding only when that field is present. A new signature requires the receipt binding. Staging also refuses a checksum list larger than the verifier accepts.

The signature proves origin: this repository, `main`, one commit, this workflow.
**It approves no release.** The build stays unqualified, a signature meets none of
the ten [release claims](../release-contract.md), and the
[release verification](verify-release-distribution.md) refuses these files.

## Install without compiling

Use a trusted checkout on Linux amd64, Python 3.11+, Bash, curl, GNU coreutils,
and an authenticated GitHub CLI. Allow space for both artifacts and a private
executable temporary directory. Independently confirm the full `COMMIT` and
numeric `RUN` of a successful [main signing run](../../.github/workflows/pre-release-1a-signatures.yml).
With those two variables set, run from the checkout root.

```sh
set -eu
dest=$(mktemp -d "$HOME/tatarus-eval.XXXXXXXX")
python3 -I -B tools/ci/install_verified.py --run "${RUN:?}" --commit "${COMMIT:?}" --directory "$dest"
"$dest/tatarusctl" --help
```

The [installer](../../tools/ci/install_verified.py) checks the signed file set,
pinned builder and workflow, exact commit and run, commissioned rehearsal,
and all five CycloneDX inventories against their executable digests and source
revision. A changed file, missing companion or older unbound receipt stops
installation. It checks a private copy again before linking the executable
into the destination and never overwrites an existing file.

The installer defaults to `tatarusctl`. Select `--program tatarus-extproc-server`
or `--program tatarus-tokend` to install a single service instead. It starts
nothing and supplies no credentials. The connector and replicated log remain
separate deployment dependencies. This verifies an engineering build on main.
It grants no production authority and refuses the disposable single-host assets.

## Download

You need Linux amd64, Python 3.11 or later, a signed-in GitHub CLI and about
2 GB of space. Work in your own clone of this repository. Take `RUN` from the
workflow's page and `COMMIT` from the run.

```sh
RUN=...      # run ID
COMMIT=...   # full commit SHA on main
work=$(mktemp -d)
gh run download "$RUN" --repo aisecnomad/Nexus-TatarusGate --dir "$work/downloads" \
  --name "pre-release-1a-$COMMIT" --name "commissioned-engineering-$COMMIT"
gh run download "$RUN" --repo aisecnomad/Nexus-TatarusGate --dir "$work/signatures" \
  --name "pre-release-1a-signatures-$COMMIT"
```

## Verify

```sh
tools/ci/fetch_cosign.sh "$work/bin"
python3 -I -B tools/ci/signed_distribution.py verify --commit "$COMMIT" \
  --downloads "$work/downloads" --signatures "$work/signatures" --cosign "$work/bin/cosign"
```

It prints `verified <count> files built from <commit> on main`, or it exits
with a non-zero status and gives the reason in lines that start with
`signed distribution refused:`. Do not use a refused build. Text from the
download or from cosign is shown there as printable ASCII only.

| It checks | So it refuses |
| --- | --- |
| The signature on `SHA256SUMS`, with this workflow's exact identity on `main` and your commit | A list signed by another workflow, branch, repository or commit, or changed after signing |
| The [SLSA provenance](https://slsa.dev/spec/v0.2/provenance): builder, repository and its permanent ID, commit, workflow, and every file name with its digest | A build from a re-created repository, or two files under each other's names |
| Every downloaded file against the signed list | A changed, missing or added file |
| The form of both Sigstore files, a v0.3 bundle | A file that cosign and the provenance check could read differently |

The following commands check the signature and the files listed in `SHA256SUMS`.
Use the Python verifier above to check the provenance and detect unlisted files.

```sh
"$work/bin/cosign" verify-blob --bundle "$work/signatures/SHA256SUMS.sigstore.json" \
  --certificate-identity https://github.com/aisecnomad/Nexus-TatarusGate/.github/workflows/pre-release-1a-signatures.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository aisecnomad/Nexus-TatarusGate \
  --certificate-github-workflow-ref refs/heads/main \
  --certificate-github-workflow-sha "$COMMIT" "$work/signatures/SHA256SUMS" &&
  (cd "$work/downloads" && sha256sum --check --strict --quiet "$work/signatures/SHA256SUMS")
```

Keep the identity exact, with no pattern. A copy of the workflow on another
branch also gets a valid certificate, which differs only in its branch.

**Without a network:** cosign normally fetches Sigstore's current trusted root.
Add `--trusted-root FILE` to either command, with a `trusted_root.json` that you
got from a channel you trust and not with the download.

## Find the chart, the image and their inventory

A cluster is installed from one archive of the verified set.

```sh
tar -xf "$work/downloads/commissioned-engineering-$COMMIT/engineering-distribution.tar" -C "$work"
IMAGES="$work/engineering-distribution/distribution.json"
```

`distribution.json` lists the digests of the chart archive and the image next to it,
the image of every container of the chart, and the five programs inside the image.
They are the programs under `candidate-build/candidate/binaries` in the other
artifact. The [qualification of a cluster](qualify-release-1a.md#the-deployment-manifest)
takes this file as `IMAGES`. The other artifact has a chart and a
`distribution.json` too. Do not use those. That chart is the same chart under
another version, so its digest is not the one in `IMAGES`. That
`distribution.json` lists the per-service images, and the qualification refuses it.

## What a signature does not tell you

- That anyone reviewed the build. One person can merge to `main` and start the workflow.
- That a deployment works. The rehearsal runs on one machine with short-lived test identities.
- That the files are current. They expire after 14 days, while the two public
  [transparency log](https://docs.sigstore.dev/logging/overview/) entries of each run stay.

The records inside the build still say `unsigned-unqualified`, because they are
written before the signature exists.
