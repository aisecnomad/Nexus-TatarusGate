# Verify the Phase 4 and 5 integration candidate

Use a dedicated, clean Linux checkout with full parent history. The parent
commits in [the manifest](../../tools/ci/capability_pack.py) bind the
combined matrix, signed findings and admission, and the framework adapters.
A change to those parents needs review and a fresh run. Keep all receipts
with the exact commit under test. A merge or rebuild creates a new candidate.

## What each run proves

- `python3 -B tools/ci/build_fips.py --regression` checks the FIPS build,
  runs ordinary workspace tests and requires all five external cases to
  exist in the compiled test inventory. It emits no capability report.
- Adding `--capability-report` requires the external cases to run in the
  same staged workspace and target directory. A missing target, fixture,
  failed or skipped case, changed executable or wrong ancestry prevents
  publication. A previous report is never replaced. Record a failed run
  separately and retry with a fresh output path.

## Run the external cases

Use the toolchain and pinned bindgen in the
[build workflow](../../.github/workflows/fips-candidate.yml). Run as an
unprivileged user on a worker with loopback and Unix sockets, PostgreSQL
17+ server and matching client tools including `pg_dump` and `pg_restore`,
OpenSSL and curl. Configure the checksum-verified binaries in
[`TATARUS_KUBE_FIXTURES`](reviewed-workload-admission.md) and all paths
and the model digest in the [media fixture guide](media-inspection.md).
Use controlled fixtures with no customer data or production credentials.

```sh
out="$(mktemp -d)"
python3 -B tools/ci/build_fips.py --target-dir "$out/build" \
  --regression --capability-report "$out/results.json"
```

Expect exactly five passed cases. Check memory persistence and erasure,
discovery replay and budget, admission through the API server, watch-store
authorisation and restore, and real recorded media conversion. Compare
the commit, parents, OS, kernel, target and executable hashes against the
approved candidate. Retain the workflow run and fixture provenance with
the report. The report is unsigned and cannot certify an environment,
supply an independent audit or establish a deployment result.

## Promotion and recovery

Apply `crates/tatarus-governance/sql/discovery-complete-generation.sql`
with the schema owner before upgrading the discovery writer and read-only
admission client. Keep promotion frozen until a complete, signed scan of
the active enforced generation commits. Monitor refused promotions, 503s,
outstanding discovery holds and ambiguous commits. Reconcile the durable
watermark before a retry. On rollback, freeze publication, drain the writer
and keep the new column, holds, access ledger and key-retirement state.
Do not resume promotion through an older reader that lacks the generation
check. Requalify the corrected candidate before opening promotion.
