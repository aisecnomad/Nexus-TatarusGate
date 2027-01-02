# Verified CI

Branch protection for `main` requires the **Verified CI** aggregate job in [`verified-ci.yml`](../../.github/workflows/verified-ci.yml). The workflow runs on every pull request, merge group and push to `main` without path filters.

## Shape

| Job | Runs | What it proves |
| --- | --- | --- |
| `inventory` | always | no tracked Cargo output anywhere (`check_tracked_output.py`); which lanes have code in this tree (`lanes.py`); on a pull request, no lane that exists on the base commit is switched off by the change (`lanes_guard.py`, run against a checkout of the base) |
| `workflows` | always | Action pins with the SLSA builder release-tag exception described under [Release gate](#release-gate), a read-only default token and `persist-credentials: false` (`check_action_pins.py`). Zizmor audits the workflows. The checker tests include verifying the binary linkage table in `docs/kernel/crate-status.md` with `crate_status.py`, and that every relative link in tracked Markdown names a tracked path and an existing heading (`check_doc_links.py`; no network call). |
| `secrets` | always | gitleaks over every commit reachable from the checked-out ref (the PR merge commit, or `main`), binary fetched at a pinned version and SHA-256 |
| `reference` | when `reference/tests` exists | the Python reference gateway tests; OAuth discovery on the pinned agentgateway release (binary fetched by `fetch_agentgateway.sh` at a pinned version and SHA-256); the local drill, and its exported receipt chain authenticated by Nexus-Symbiote at a pinned commit, and the shared tool-pin contract replayed through it, when those scripts exist |
| `rust` | when a root `Cargo.toml` exists | fmt, clippy `-D warnings`, tests, build, rustdoc with warnings denied, licence review, cargo-deny when `deny.toml` exists |
| `controller` | when `controller/go.mod` exists | gofmt, vet, race tests, no external dependencies, no command packages, no non-internal Go package across tracked Go modules imports a differential package (`check_go_differential.py`), canonical-JSON fuzzing |
| `contracts` | when `tests/fixtures/contracts` exists | every `SHA256SUMS` manifest under it against its files; `tests/check_contracts.py` when present; the Python and Go canonical-JSON oracles under `contracts/jcs` when present |
| `conformance` | when `conformance/package.json` exists | `npm ci --ignore-scripts`, `npm test` |
| `deny` | when a root `Cargo.toml` exists | `deny.toml` is present, and cargo-deny 0.22.3, built from crates.io with `--locked`, passes advisories, bans, licences and sources with `--locked --all-features` |
| `msrv` | when a root `Cargo.toml` exists | the workspace checks (`cargo check --workspace --all-targets --locked`) on the `rust-version` the root `Cargo.toml` declares, which must be present |
| `traceability` | when `docs/traceability/requirements` or `tools/traceability` exists | the requirements register validates; `coverage.md` is current; the tools' own tests. PyYAML from `requirements-traceability.txt` (hash-locked). The evidence check, which asks cargo to list each named test, runs in the `rust` lane after the test build |
| `fork` | when `tools/ci/agentgateway` exists | replays `tools/ci/agentgateway/compatibility.patch` cleanly onto the pinned `agentgateway` base (`rehearse.sh`) and verifies the patched workspace |
| `fuzz-smoke` | when `fuzz/Cargo.toml` exists | invokes the reusable [fuzz workflow](../../.github/workflows/fuzz.yml) for 10 seconds per target across six parse targets, using its pinned nightly toolchain, cargo-fuzz version and resource limits; the aggregate requires success |
| `coverage` | when a root `Cargo.toml` exists, except proven prose-only or identical PR inputs | invokes the reusable [coverage workflow](../../.github/workflows/coverage.yml); the locked, instrumented workspace must meet the reviewed line-coverage floor |
| `verified-ci` | always | the three repository-wide jobs succeeded and no lane failed; absent lanes and proven unchanged coverage or distribution inputs may skip |

Also runs weekly (Monday 05:23 UTC) for cargo-deny advisories.

The separate fuzz workflow retains its 60-second PR and 300-second weekly budgets per target. See the [fuzz guide](../../fuzz/README.md) for running or extending a campaign.

### Required coverage

Coverage runs once through Verified CI for source and dependency pull requests,
merge groups and pushes. It uses the existing pinned compiler and
`cargo-llvm-cov`, separate measurement runners with 90-minute caps, and the reviewed
87.54% baseline with its 0.5 percentage-point tolerance. It does not update that
baseline automatically. A failed or cancelled measurement fails Verified CI.
The standalone coverage workflow retains its manual and Wednesday schedules.
New PR pushes cancel their superseded measurements; each merged main commit
retains its own measurement.

The selector compares committed trees, not working-tree files or a list of
known source extensions. Every unknown path requires coverage, including SDKs,
contracts, fixtures, workflow files and documentation outside four named root
prose files. Only identical trees or changes confined to regular-file
`README.md`, `CONTRIBUTING.md`, `SECURITY.md` and `CODE_OF_CONDUCT.md` can skip.
For a pull request or merge group, the selector runs from the trusted base
checkout. Candidate edits to the selector cannot select their own skip. When
the base does not yet contain the selector, or a comparison is unavailable,
coverage runs. Pushes, schedules and manual runs always measure.

`rust-workspace.yml` and `supply-chain.yml` are retired — every gate they held now runs here:

| Gate | Was in | Now in |
| --- | --- | --- |
| `cargo fmt --all --check` | `rust-workspace.yml` | `rust` lane |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | `rust-workspace.yml` | `rust` lane |
| `cargo test --workspace --locked`, warnings denied | `rust-workspace.yml` | `rust` lane (`RUSTFLAGS=-D warnings` for the whole workflow) |
| `cargo doc` with `RUSTDOCFLAGS=-D warnings` | `rust-workspace.yml` | `rust` lane |
| `tatarus-devpki` is a dev-dependency only | `rust-workspace.yml` on 015EESHwGGsq's branch | `rust` lane |
| Builds on the declared `rust-version` | `rust-workspace.yml` on 015EESHwGGsq's branch | `msrv` job |
| `tests/fixtures/contracts/tatarus-canon` digests | `rust-workspace.yml` | `contracts` lane, which checks every `SHA256SUMS` under `tests/fixtures/contracts` with `--strict` |
| Requirements register is well formed | `rust-workspace.yml` | `traceability` lane |
| `coverage.py --check` and the tools' unit tests | `rust-workspace.yml` | `traceability` lane |
| Every test that `docs/kernel/known-limits.md` cites still exists, as a test, and no section of it uses a row number twice (`known_limits.py`, run by the tools' unit tests) | `verified-ci.yml` | `traceability` lane |
| `evidence.py --check` (asks cargo to list each named test) | `rust-workspace.yml` | `rust` lane, after the test build |
| cargo-deny 0.22.3 from crates.io, `--locked --all-features`, advisories, bans, licences and sources | `supply-chain.yml` | `deny` job; the weekly schedule above keeps the advisory check running on an unchanged lockfile |

The `deny` job replaces `EmbarkStudios/cargo-deny-action` — that action's Dockerfile downloaded cargo-deny with `curl` and checked no hash, so the SHA pin did not pin the binary.

## Adding or changing a lane

Each lane belongs to the workstream that owns its directory. Pin remote actions by full commit SHA and add a trailing release-tag comment for reviewers; `check_action_pins.py` enforces the SHA and warns when the comment is absent. Container actions require a full `sha256` digest, and repository-local actions use their checked-out source. The reviewed SLSA reusable builders require a `vX.Y.Z` release tag for their verified builder identity; see [Release gate](#release-gate). Add required jobs here so a workflow path filter cannot leave the check pending. Retire a lane by deleting its `lanes.py` entry in the same PR that removes its directory. Removing only its marker fails `lanes_guard.py`.

Runs on `main` have their own concurrency group (never cancelled by the next merge). Branch runs are superseded by the next push.

## Pinned tools

Lock files are data, never sourced: `read_lock.sh <file> <PREFIX_>` sets each `PREFIX_NAME=value` line as a variable and refuses any other line, a name without the prefix (so a lock cannot set `PATH` or `BASH_ENV`) and a name set twice. A comment is a `#` after spaces and tabs only, and a value is letters, digits and `. _ / : @ + = -`, read in the C locale. `release_gate.py` reads `release.lock` by the same rules, and `tests/test_read_lock.py` checks the two readers against each other line by line.

- `tools/ci/requirements.txt`: Python tools installed with `--require-hashes`.
- `tools/ci/gitleaks.lock`: gitleaks version and archive SHA-256, consumed by `fetch_gitleaks.sh`.
- `tools/ci/agentgateway.lock`: agentgateway release and Linux AMD64 binary SHA-256, consumed by `fetch_agentgateway.sh`; `reference/tests/verify_agentgateway_discovery.py` pins the same digest and both must change together.
- `tools/ci/slsa-verifier.lock`: slsa-verifier release and Linux AMD64 binary SHA-256 (the value the project publishes in its `SHA256SUM.md`), consumed by `fetch_slsa_verifier.sh` in the release gate.
- `tools/ci/cosign.lock`: cosign release and Linux AMD64 binary SHA-256, consumed by `fetch_cosign.sh`. Signing jobs have no checkout and keep a literal copy; `tests/test_fetch_cosign.py` compares every copy.
- `tools/ci/release.lock`: what a release attestation must name: source repository and its immutable repository and owner ids, entry point, builder id, build type and subject name. `release_gate.py` refuses an attestation that differs in any value.

Update a version and its hash together, from the upstream release metadata.

## Release gate

`.github/workflows/slsa-provenance.yml` is not a Verified CI lane: it runs on a final `vMAJOR.MINOR.PATCH` tag push or a dispatch, produces a SLSA provenance attestation for `source.tar.gz` with the pinned generic generator, then its `gate` job checks that attestation twice. A prerelease or build-metadata tag does not start the push run. A dispatch on such a tag records the skip with `tools/ci/release_tag_class.py` and does not call `release_gate.py`, which still accepts only `vMAJOR.MINOR.PATCH`. The pinned `slsa-verifier` checks the signature, the Rekor entry, the source, the tag and the builder. `tools/ci/release_gate.py` reads the DSSE payload as data and compares every pinned value in `tools/ci/release.lock`, including the repository's immutable id, so a repository re-created under the same name is refused. It verifies no signature; it exists so that the pins are one reviewed file and so that the refusals can be unit-tested offline (`tools/ci/tests/test_release_gate.py`, which includes a real signed attestation from the slsa-verifier project that passes with that project's pins and is refused with ours).

The drills run on every run of the workflow and the job fails unless each is refused: the attestation against the wrong repository (both checks), a tampered archive (both checks), a rewritten branch ref (the pinned-values check), a release on a synthetic commit that `main` does not contain (the same `tools/ci/release_on_main.sh` the release-condition step runs, which must exit 1 and say `REFUSED`), and, on a dispatch, the real attestation as a release (both checks). The verifier's output is kept and must be a refusal (`FAILED`), not an outage or a crash; on a tag run it must also name the one wrong value. A tag run adds the positive path, and a tag on a commit that is not on `main` fails. The workflow publishes nothing: `upload-assets` is false.

The generator is called by its release tag, not a SHA. slsa-github-generator v2.1.0 requires `@vX.Y.Z`: the generator writes that ref into the builder id, and a commit SHA fails with `Invalid ref: <40-hex>. Expected ref of the form refs/tags/vX.Y.Z`, including the commit tag v2.1.0 points at (`f7dd8c54c2067bafc12ca7a55595d5ee9b75204a`). A workflow called by SHA has no branch or tag identity, so slsa-verifier cannot tell a commit on the project's main branch from a fork commit (slsa-verifier issue 12; slsa-github-generator issue 4440). Scorecard's Pinned-Dependencies check flags the tag ref for that reason. `check_action_pins.py` allows exactly `@vX.Y.Z` for these builders and a SHA for every other action. The release condition itself (a release is a commit that `main` contains) is `tools/ci/release_on_main.sh`, tested offline on every Verified CI run by `tools/ci/tests/test_release_on_main.py` against a throwaway repository: exit 0 on `main`, exit 1 and `REFUSED` for a release off `main`, exit 0 with a report for a dispatched build off `main`, and exit 2, never a pass, for anything it cannot check. The same test pins every line of code in the workflow, so that no line that bash or the runner reads can be added, removed or changed anywhere in it without a change to the test in the same commit; a comment, or a blank line, that neither reads is left out. A comment is a line whose first character after spaces and tabs is `#`, unless it holds `${{` (the runner expands an expression in a `run:` script, comments included, before bash reads it) or follows a line that ends in a backslash (bash joins the two, and the `#` ends the command); a blank line after a backslash is code for the same reason. Narrower tests say why the parts matter: the release condition and its drill, both checks and the two steps that give the first its verifier and its pins, the keys of the workflow and of the `gate` job, the names and order of its steps, the two write grants and `upload-assets: false`, and no `continue-on-error` or `|| true` in the gate job. The gate's `if:` lines are pinned too: the verifier runs on every tag, `release_gate.py` runs only when the tag has no `-` or `+`, a prerelease or build tag runs `release_tag_class.py` instead, and a dispatch is refused as a release. The generator's job is granted `contents: write` only because GitHub checks the permissions of every job of a called workflow when it creates the run, whether or not the job runs, and the generator's `upload-assets` job declares it; with `upload-assets: false` that job is skipped. The files of the release path (the workflow, `release_on_main.sh`, `fetch_slsa_verifier.sh`, `read_lock.sh`, `release_gate.py`, `release_tag_class.py` and the two lock files) hold only printable ASCII, a tab, a line feed and the em dash, so no character can make a line read as a comment and run as a command, and none of them names `GITHUB_PATH` or `GITHUB_ENV`. Neither lock file is sourced: `read_lock.sh` reads them for the workflow and `release_gate.py` reads `release.lock`, and each of their lines must still be a comment, a blank line, or one of their pinned names set to a value that bash cannot expand or split, so that the file, a reader of the diff and both readers agree. `tests/test_fetch_slsa_verifier.py` runs the fetch script with a stand-in `curl` and checks that a download that does not match the pinned SHA-256 is never made executable or run. `release_on_main.sh` is run a second time with the variables a real release run sets (`GITHUB_SHA` for the commit under test, the workflow's name, a tag ref) and must answer exactly as it does without them, and a second test refuses any `$` name other than its arguments and its own variables, and the commands `eval`, `env`, `printenv`, `compgen`, `declare`, `typeset`, `local`, `export`, `source`, `exec`, `bash`, `sh`, `python` and `perl`, `/proc` and `${!...}`. That is a list, not a proof: `set | grep` still reads a variable no test sets. What the tests cannot see is a change that edits the workflow and the test together, or a script that keys on something no test sets up, such as the date or the network; review is the control for both. The hosted branch rehearsal authenticated the generated Sigstore bundle and recorded the tag, repository, digest and ancestry refusals. The protected-tag release path still needs a positive run. [Hosted evidence](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/47598281061)

## Engineering signatures

`.github/workflows/pre-release-1a-signatures.yml` is not a Verified CI lane either. Daily, and on a dispatch, it builds the engineering distribution from `main` through `engineering-distribution.yml` and signs what that build retained. `signed_distribution.py stage` compares the build with its own record and lists every file in one `SHA256SUMS`. One job with no checkout signs that file with cosign, and the SLSA generator attests every name and digest in it. The last job runs `verify`, then `drill`, which requires nine wrong expectations to be refused for the right reason. The signing workflows take the two uploads of the build, and the unverified signature, by the ID of the upload and not by name. The generator hands over no ID, so its provenance is taken by name and checked against the signed list. Each Sigstore file has to be a v0.3 bundle, so that cosign and the Python checks read the same bytes. The signature is proof of origin: the release gate above accepts neither this workflow nor a branch. [Verify a signed build](../../docs/how-to/verify-pre-release-1a.md) is the user's side.

## Local run

```bash
python3 tools/ci/check_action_pins.py
python3 -m unittest discover -s tools/ci/tests
python3 tools/ci/lanes.py
python3 tools/ci/check_tracked_output.py
python3 tools/ci/check_doc_links.py
python3 tools/ci/lanes_guard.py --base /path/to/main/checkout --head .
```

Run the release gate on an attestation by hand (the lock defaults to `tools/ci/release.lock`):

```bash
python3 -I tools/ci/release_gate.py --provenance source.tar.gz.intoto.jsonl --artifact source.tar.gz --tag v1.2.3
```
