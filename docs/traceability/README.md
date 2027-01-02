# Traceability

The register gives each of the specification’s 3,889 normative statements a stable ID for code, tests and status reports.

| Piece | What it is | Check |
| --- | --- | --- |
| [`requirements/`](requirements/) | The register: one entry per normative statement, with its kind, components, phase and whether a failure of it is security-critical. 23 files, one per specification section. | `python3 tools/traceability/validate.py` |
| [`component-code.yaml`](component-code.yaml) | For each component in the register's vocabulary, what code exists on this branch (`none`, `primitives`, `library`) and on other branches. A judgement about code, kept by hand. | `python3 tools/traceability/coverage.py --check` |
| [`coverage.md`](coverage.md) | Generated from the two above. Counts the requirements that cannot be met yet because they name a component nobody has built. | `python3 tools/traceability/coverage.py --check` |
| [`evidence.yaml`](evidence.yaml) | Hand-kept. For a requirement, the named tests that exercise it, what they show and what they do not. | `python3 tools/traceability/evidence.py --check` (every requirement and test exists), `--run` (every named test passes) |
| [`../kernel/known-limits.md`](../kernel/known-limits.md) | Hand-kept list of review findings that were not fixed. Each row that says it is pinned by a test names it. | `python3 tools/traceability/known_limits.py --check` (every cited test must exist and be a test, and no section may use a row number twice; a fixed finding leaves the page) |
| [`evidence.md`](evidence.md) | Generated from `evidence.yaml` and the register. | `python3 tools/traceability/evidence.py --write`; a stale page fails `--check` |

## What this does not give you

**No requirement is marked implemented or verified.** Coverage is an upper bound — which requirements *could* be met by existing code, not which *are*. Evidence lists the few requirements with named tests and states what each test does not show.

The strongest status is "a named test passes on this commit" (`evidence.py --run`). "Qualified" requires reproduction by another session per the [ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1). No entry is qualified.

Add an entry only for a test you have read. Mark `partial` when in doubt. Say what is not shown.

## Find gaps in security-critical evidence

Run these read-only queries from the repository root with the traceability dependencies installed.

```sh
python3 tools/traceability/evidence_gaps.py
python3 tools/traceability/evidence_gaps.py --prefix REV --status partial --details
python3 tools/traceability/evidence_gaps.py --phase 4 --exits-only --json
```

The summary counts matching requirements by section. Combine `--prefix`, `--component`,
`--kind`, `--phase` and `--status` to narrow the list. Each requirement counts once.
`--details` shows the exact ID and the requested verification for an unlinked requirement
or the remaining limitation for a partial entry. `--json` includes both fields and linked test names.

`--exits-only` selects roadmap exits by exact ID. An exit with no result has a null
outcome. A null `exit_gate` means the requirement is outside the exit list. Deferral
is tracked separately. Interpret any recorded outcome under the reported
[acceptance profile](acceptance.md). The report runs no tests and grants no qualification.

## Keeping the map honest

- Change `component-code.yaml` in the same commit that adds or removes the code it describes. `coverage.py`
  fails when a component is missing from the map, when the map names a component the register does not,
  when a crate does not exist, or when a `none` component lists a crate.
- Regenerate the report with `python3 tools/traceability/coverage.py --write`. A stale report fails
  `--check` and the unit tests (`python3 -m unittest discover -s tools/traceability`).

## Reproduce the named Rust cases

The Verified CI Rust job runs `python3 tools/traceability/evidence.py --check --run`
after the workspace tests. It lists the selected targets, checks ignored tests,
and runs the exact names in each package and target. Both the passing names and
the harness summary must agree with the register. Each distinct case runs once
in this additional pass, even when several requirements cite it.

To compare two runs, use independent clean checkouts of the same full Git
revision and the pinned Rust and Python dependencies. Retain the checked-out
commit, job URLs, runner provenance, exit status and both printed SHA-256 values.
For a pull request the checked-out commit can be a test merge. Compare that
revision directly. The test manifest hashes the sorted, fully qualified ASCII
names, each followed by LF. The second digest covers the exact evidence file,
including its limitations. Verify the generated page is current and the entire
job passed before using either digest.

A repeated pass in one job is an engineering check. A second reviewer must
independently run the cases on that revision, inspect the assertions and record
the scope in the ledger before reporting reproduction. Neither run establishes
that a deployed route satisfies a claim.
