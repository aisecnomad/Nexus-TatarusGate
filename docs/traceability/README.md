# Traceability

The register gives each of the specification’s 3,889 normative statements a stable ID for code, tests and status reports.

| Piece | What it is | Check |
| --- | --- | --- |
| [`requirements/`](requirements/) | The register: one entry per normative statement, with its kind, components, phase and whether a failure of it is security-critical. 23 files, one per specification section. | `python3 tools/traceability/validate.py` |
| [`component-code.yaml`](component-code.yaml) | For each component in the register's vocabulary, what code exists on this branch (`none`, `primitives`, `library`) and on other branches. A judgement about code, kept by hand. | `python3 tools/traceability/coverage.py --check` |
| [`coverage.md`](coverage.md) | Generated from the two above. Counts the requirements that cannot be met yet because they name a component nobody has built. | `python3 tools/traceability/coverage.py --check` |
| [`evidence.yaml`](evidence.yaml) | Hand-kept. For a requirement, the named tests that exercise it, what they show and what they do not. | `python3 tools/traceability/evidence.py --check` (every requirement and test exists), `--run` (every named test passes) |
| [`evidence.md`](evidence.md) | Generated from `evidence.yaml` and the register. | `python3 tools/traceability/evidence.py --write`; a stale page fails `--check` |

## What this does not give you

**No requirement is marked implemented or verified.** Coverage is an upper bound — which requirements *could* be met by existing code, not which *are*. Evidence lists the few requirements with named tests and states what each test does not show.

The strongest status is "a named test passes on this commit" (`evidence.py --run`). "Qualified" requires reproduction by another session per the [ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1). No entry is qualified.

Add an entry only for a test you have read. Mark `partial` when in doubt. Say what is not shown.

## Keeping the map honest

- Change `component-code.yaml` in the same commit that adds or removes the code it describes. `coverage.py`
  fails when a component is missing from the map, when the map names a component the register does not,
  when a crate does not exist, or when a `none` component lists a crate.
- Regenerate the report with `python3 tools/traceability/coverage.py --write`. A stale report fails
  `--check` and the unit tests (`python3 -m unittest discover -s tools/traceability`).
