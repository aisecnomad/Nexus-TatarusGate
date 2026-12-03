# Traceability

The specification has about 3,900 normative statements. This directory keeps them as a register, so that
code, tests and status can refer to each by a stable ID.

| Piece | What it is | Check |
| --- | --- | --- |
| [`requirements/`](requirements/) | The register: one entry per normative statement, with its kind, components, phase and whether a failure of it is security-critical. 23 files, one per specification section. | `python3 tools/traceability/validate.py` |
| [`component-code.yaml`](component-code.yaml) | For each component in the register's vocabulary, what code exists on this branch (`none`, `primitives`, `library`) and on other branches. A judgement about code, kept by hand. | `python3 tools/traceability/coverage.py --check` |
| [`coverage.md`](coverage.md) | Generated from the two above. Counts the requirements that cannot be met yet because they name a component nobody has built. | `python3 tools/traceability/coverage.py --check` |

## What this does not give you

**No requirement is marked implemented or verified.** The coverage page is an upper bound: it says which
requirements could be met by code that exists, not which are. As of this writing no code or document refers
to a requirement ID (the check is `grep -rE '\b[A-Z]{2,6}-[0-9]{3}\b' crates docs/adr docs/kernel` against the
register's IDs: zero hits).

The next layer is evidence: for a requirement whose components all have code, an entry that names the
test that exercises it. It is not built. When it is, the strongest status will be "a named test passes on
this commit", and "qualified" will be reserved for requirements whose test another session has also
reproduced, as the [ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1) requires before a
control is claimed.

## Keeping the map honest

- Change `component-code.yaml` in the same commit that adds or removes the code it describes. `coverage.py`
  fails when a component is missing from the map, when the map names a component the register does not,
  when a crate does not exist, or when a `none` component lists a crate.
- Regenerate the report with `python3 tools/traceability/coverage.py --write`. A stale report fails
  `--check` and the unit tests (`python3 -m unittest discover -s tools/traceability`).
