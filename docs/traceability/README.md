# Traceability

The specification has about 3,900 normative statements. This directory keeps them as a register, so that
code, tests and status can refer to each by a stable ID.

| Piece | What it is | Check |
| --- | --- | --- |
| [`requirements/`](requirements/) | The register: one entry per normative statement, with its kind, components, phase and whether a failure of it is security-critical. 23 files, one per specification section. | `python3 tools/traceability/validate.py` |
| [`component-code.yaml`](component-code.yaml) | For each component in the register's vocabulary, what code exists on this branch (`none`, `primitives`, `library`) and on other branches. A judgement about code, kept by hand. | `python3 tools/traceability/coverage.py --check` |
| [`coverage.md`](coverage.md) | Generated from the two above. Counts the requirements that cannot be met yet because they name a component nobody has built. | `python3 tools/traceability/coverage.py --check` |
| [`evidence.yaml`](evidence.yaml) | Hand-kept. For a requirement, the named tests that exercise it, what they show and what they do not. | `python3 tools/traceability/evidence.py --check` (every requirement and test exists), `--run` (every named test passes) |
| [`evidence.md`](evidence.md) | Generated from `evidence.yaml` and the register. | `python3 tools/traceability/evidence.py --write`; a stale page fails `--check` |

## What this does not give you

**No requirement is marked implemented or verified.** The coverage page is an upper bound: it says which
requirements could be met by code that exists, not which are. The evidence layer is a start, not a measure:
[`evidence.md`](evidence.md) lists the few requirements that have an entry, with the tests that exercise
each and, in words, what those tests do not show. Most entries are partial, because most requirements name
a component (the Engine, the PEP) that is built to the level of primitives only.

The strongest status the evidence layer gives is "a named test passes on this commit", checked by
`evidence.py --run`. It cannot check that the test shows what the entry says: that is a reading, by one
session. "Qualified" is reserved for requirements whose test another session has also reproduced, as the
[ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1) requires before a control is claimed, and
no entry is qualified.

An entry is written from the body of the test, not its name. Add one only for a test you have read, make
it `partial` when in doubt, and say what is not shown.

## Keeping the map honest

- Change `component-code.yaml` in the same commit that adds or removes the code it describes. `coverage.py`
  fails when a component is missing from the map, when the map names a component the register does not,
  when a crate does not exist, or when a `none` component lists a crate.
- Regenerate the report with `python3 tools/traceability/coverage.py --write`. A stale report fails
  `--check` and the unit tests (`python3 -m unittest discover -s tools/traceability`).
