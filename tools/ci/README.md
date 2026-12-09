# Verified CI

`.github/workflows/verified-ci.yml` is the single required check for `main`
(Coordination ledger, item E). It runs on every pull request and every push to
`main`, and ends in one job, **Verified CI**, that branch protection requires.

## Shape

| Job | Runs | What it proves |
| --- | --- | --- |
| `inventory` | always | no tracked Cargo output anywhere (`check_tracked_output.py`); which lanes have code in this tree (`lanes.py`); on a pull request, no lane that exists on the base commit is switched off by the change (`lanes_guard.py`, run against a checkout of the base) |
| `workflows` | always | every action pinned by commit SHA, read-only token, `persist-credentials: false` (`check_action_pins.py`); zizmor audit of every workflow |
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
| `verified-ci` | always | the three repository-wide jobs succeeded and no lane failed (a lane may only be skipped because its directory is absent) |

The workflow also runs weekly (Monday 05:23 UTC) so that cargo-deny sees new advisories, and the pinned tools are fetched and checked, without waiting for a push.

`rust-workspace.yml` and `supply-chain.yml`, which PR 20 added with path filters, are retired. Every gate they held runs in Verified CI, the one check meant to be required on `main`, so a path filter cannot skip it:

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
| `evidence.py --check` (asks cargo to list each named test) | `rust-workspace.yml` | `rust` lane, after the test build |
| cargo-deny 0.22.3 from crates.io, `--locked --all-features`, advisories, bans, licences and sources | `supply-chain.yml` | `deny` job; the weekly schedule above keeps the advisory check running on an unchanged lockfile |

The `deny` job replaces `EmbarkStudios/cargo-deny-action`. That action was pinned by SHA, but its Dockerfile downloads cargo-deny 0.22.2 with `curl` and checks no hash, so the pin did not pin the binary it ran. PyYAML for the traceability checks now comes from a hash-locked requirements file instead of the runner's apt.

## Adding or changing a lane

A lane belongs to the workstream that owns its directory. Edit only your own
lane's steps. Keep every action pinned by a full commit SHA with the release
tag in a trailing comment; `check_action_pins.py` fails the build otherwise.

`check_action_pins.py` accepts a workflow only if it is written in a strict
YAML subset that it parses exactly. Every refusal names the construct and what
to write instead. Its rules are checked on the parsed tree, and, when PyYAML
is installed, every accepted file is also read by PyYAML and LibYAML, and must
come out the same. A local action (`uses: ./path`) is followed into its
`action.yml` or `action.yaml`, which is held to the same rules. A file of
another spelling, a path that leaves the repository or a symlink is refused.
A workflow or action file over 128 KiB is refused unread. A repository with
no workflow files fails, unless the run passes `--allow-no-workflows`. Job
`container:` and `services:` images are not checked yet.

A path-filtered workflow cannot be a required check, because it reports
nothing when skipped; add a job here instead. The former `reference.yml` and
`jcs.yml` were such duplicates and were removed once their steps ran here.

Retiring a lane is its own reviewed change: delete its entry from `lanes.py`
in the same pull request that removes its directory. A pull request that only
removes the marker (for example `controller/go.mod`) fails `lanes_guard.py`.

Runs on `main` each have their own concurrency group, so a merge's run is
never cancelled by the next merge; runs on a branch are superseded by the
next push to it.

## Pinned tools

Lock files are data, never sourced: `read_lock.sh <file> <PREFIX_>` sets each `PREFIX_NAME=value` line as a variable and refuses any other line, a name without the prefix (so a lock cannot set `PATH` or `BASH_ENV`) and a name set twice. A comment is a `#` after spaces and tabs only, and a value is letters, digits and `. _ / : @ + = -`, read in the C locale. `release_gate.py` reads `release.lock` by the same rules, and `tests/test_read_lock.py` checks the two readers against each other line by line.

- `tools/ci/requirements.txt`: Python tools installed with `--require-hashes`.
- `tools/ci/gitleaks.lock`: gitleaks version and archive SHA-256, consumed by `fetch_gitleaks.sh`.
- `tools/ci/agentgateway.lock`: agentgateway release and Linux AMD64 binary SHA-256, consumed by `fetch_agentgateway.sh`; `reference/tests/verify_agentgateway_discovery.py` pins the same digest and both must change together.
- `tools/ci/slsa-verifier.lock`: slsa-verifier release and Linux AMD64 binary SHA-256 (the value the project publishes in its `SHA256SUM.md`), consumed by `fetch_slsa_verifier.sh` in the release gate.
- `tools/ci/release.lock`: what a release attestation must name: source repository and its immutable repository and owner ids, entry point, builder id, build type and subject name. `release_gate.py` refuses an attestation that differs in any value.

Update a version and its hash together, from the upstream release metadata.

## Release gate

`.github/workflows/slsa-provenance.yml` is not a Verified CI lane: it runs on a `v*` tag push or a dispatch, produces a SLSA provenance attestation for `source.tar.gz` with the pinned generic generator, then its `gate` job checks that attestation twice. The pinned `slsa-verifier` checks the signature, the Rekor entry, the source, the tag and the builder. `tools/ci/release_gate.py` reads the DSSE payload as data and compares every pinned value in `tools/ci/release.lock`, including the repository's immutable id, so a repository re-created under the same name is refused. It verifies no signature; it exists so that the pins are one reviewed file and so that the refusals can be unit-tested offline (`tools/ci/tests/test_release_gate.py`, which includes a real signed attestation from the slsa-verifier project that passes with that project's pins and is refused with ours).

The drills run on every run of the workflow and the job fails unless each is refused: the attestation against the wrong repository (both checks), a tampered archive (both checks), a rewritten branch ref (the pinned-values check), a release on a synthetic commit that `main` does not contain (the same `tools/ci/release_on_main.sh` the release-condition step runs, which must exit 1 and say `REFUSED`), and, on a dispatch, the real attestation as a release (both checks). The verifier's output is kept and must be a refusal (`FAILED`), not an outage or a crash; on a tag run it must also name the one wrong value. A tag run adds the positive path, and a tag on a commit that is not on `main` fails. The workflow publishes nothing: `upload-assets` is false.

The generator is called by its release tag, not a SHA, because the SLSA generator writes the calling ref into the builder id and documents that other refs fail; `check_action_pins.py` allows exactly that form for the builders and nothing else. The release condition itself (a release is a commit that `main` contains) is `tools/ci/release_on_main.sh`, tested offline on every Verified CI run by `tools/ci/tests/test_release_on_main.py` against a throwaway repository: exit 0 on `main`, exit 1 and `REFUSED` for a release off `main`, exit 0 with a report for a dispatched build off `main`, and exit 2, never a pass, for anything it cannot check. The same test pins every line of code in the workflow, so that no line that bash or the runner reads can be added, removed or changed anywhere in it without a change to the test in the same commit; a comment, or a blank line, that neither reads is left out. A comment is a line whose first character after spaces and tabs is `#`, unless it holds `${{` (the runner expands an expression in a `run:` script, comments included, before bash reads it) or follows a line that ends in a backslash (bash joins the two, and the `#` ends the command); a blank line after a backslash is code for the same reason. Narrower tests say why the parts matter: the release condition and its drill, both checks and the two steps that give the first its verifier and its pins, the keys of the workflow and of the `gate` job, the names and order of its steps, the two write grants and `upload-assets: false`, and no `continue-on-error`, extra `if:` or `|| true` in the gate job. The generator's job is granted `contents: write` only because GitHub checks the permissions of every job of a called workflow when it creates the run, whether or not the job runs, and the generator's `upload-assets` job declares it; with `upload-assets: false` that job is skipped. The files of the release path (the workflow, `release_on_main.sh`, `fetch_slsa_verifier.sh`, `read_lock.sh`, `release_gate.py` and the two lock files) hold only printable ASCII, a tab, a line feed and the em dash, so no character can make a line read as a comment and run as a command, and none of them names `GITHUB_PATH` or `GITHUB_ENV`. Neither lock file is sourced: `read_lock.sh` reads them for the workflow and `release_gate.py` reads `release.lock`, and each of their lines must still be a comment, a blank line, or one of their pinned names set to a value that bash cannot expand or split, so that the file, a reader of the diff and both readers agree. `tests/test_fetch_slsa_verifier.py` runs the fetch script with a stand-in `curl` and checks that a download that does not match the pinned SHA-256 is never made executable or run. `release_on_main.sh` is run a second time with the variables a real release run sets (`GITHUB_SHA` for the commit under test, the workflow's name, a tag ref) and must answer exactly as it does without them, and a second test refuses any `$` name other than its arguments and its own variables, and the commands `eval`, `env`, `printenv`, `compgen`, `declare`, `typeset`, `local`, `export`, `source`, `exec`, `bash`, `sh`, `python` and `perl`, `/proc` and `${!...}`. That is a list, not a proof: `set | grep` still reads a variable no test sets. What the tests cannot see is a change that edits the workflow and the test together, or a script that keys on something no test sets up, such as the date or the network; review is the control for both. The hosted branch rehearsal authenticated the generated Sigstore bundle and recorded the tag, repository, digest and ancestry refusals. The protected-tag release path still needs a positive run. [Hosted evidence](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/47598281061)

## Local run

```bash
python3 tools/ci/check_action_pins.py
python3 -m unittest discover -s tools/ci/tests
python3 tools/ci/lanes.py
python3 tools/ci/check_tracked_output.py
python3 tools/ci/lanes_guard.py --base /path/to/main/checkout --head .
```

Run the release gate on an attestation by hand (the lock defaults to `tools/ci/release.lock`):

```bash
python3 -I tools/ci/release_gate.py --provenance source.tar.gz.intoto.jsonl --artifact source.tar.gz --tag v1.2.3
```
