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
| `controller` | when `controller/go.mod` exists | gofmt, vet, race tests, no external dependencies, no command packages, shipped binaries import no differential package, canonical-JSON fuzzing |
| `contracts` | when `tests/fixtures/contracts` exists | every `SHA256SUMS` manifest under it against its files; `tests/check_contracts.py` when present; the Python and Go canonical-JSON oracles under `contracts/jcs` when present |
| `conformance` | when `conformance/package.json` exists | `npm ci --ignore-scripts`, `npm test` |
| `verified-ci` | always | the three repository-wide jobs succeeded and no lane failed (a lane may only be skipped because its directory is absent) |

## Adding or changing a lane

A lane belongs to the workstream that owns its directory. Edit only your own
lane's steps. Keep every action pinned by a full commit SHA with the release
tag in a trailing comment; `check_action_pins.py` fails the build otherwise.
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

- `tools/ci/requirements.txt`: Python tools installed with `--require-hashes`.
- `tools/ci/gitleaks.lock`: gitleaks version and archive SHA-256, consumed by `fetch_gitleaks.sh`.
- `tools/ci/agentgateway.lock`: agentgateway release and Linux AMD64 binary SHA-256, consumed by `fetch_agentgateway.sh`; `reference/tests/verify_agentgateway_discovery.py` pins the same digest and both must change together.

Update a version and its hash together, from the upstream release metadata.

## Local run

```bash
python3 tools/ci/check_action_pins.py
python3 -m unittest discover -s tools/ci/tests
python3 tools/ci/lanes.py
python3 tools/ci/check_tracked_output.py
python3 tools/ci/lanes_guard.py --base /path/to/main/checkout --head .
```
