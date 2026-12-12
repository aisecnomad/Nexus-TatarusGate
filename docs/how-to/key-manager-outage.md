# Key manager outage

| | |
|---|---|
| Trigger | A failed renewal of any working key (`OPS-060`) |
| Owner | Platform on-call and a key custodian |
| Target | The second region's replica of the key manager is serving within 15 minutes |
| What stops while it runs | Confirm the remaining lifetime of each working key. Issuance stops when its certificate expires. Vault and stored-content availability depend on their own keys and providers. |

The 15-minute target is a recovery objective. Do not assume a full
15-minute grace period on every node. Check key validity, health and
revocation availability independently.

## Steps

1. Confirm the failure is the key manager and not one caller. Two independent
   callers must fail against the primary before failing over.

   ```bash
   kubectl -n tatarus-trust logs "$TOKEN_POD" --since=5m | grep -F 'could not replace the working key'
   ```

2. Page the key custodian. Failing the key manager over to the second region
   is a custodian action, because it changes which replica may release root
   key material.
3. Use the deployment's approved key manager failover procedure. Confirm
   each client's pinned identity and restored access. Preserve active
   working keys during the transition. `tatarus-tokend` uses a configured
   software key store. Setting an endpoint environment variable cannot
   switch it to a remote replica.
4. On each Token Service node, check for a successful rotation. The log
   prints `valid_until` in Unix milliseconds (the `ts=` field is in seconds):
   compare it with the current Unix time in milliseconds. A node writes this
   line once per replacement, every 6 hours, so widen `--since` to cover the
   recovery, or read `working_key_valid_secs` from `GET /v1/token/health`,
   which answers `503` once the working key has under 1 hour left. A renewal
   log alone cannot establish which replica served the request.

   ```bash
   kubectl -n tatarus-trust logs "$TOKEN_POD" --since=7h | grep -F 'replaced the working key'
   ```

5. When the primary returns, fail back during a quiet window, the same way.

## Exit check

- A working key renewal has succeeded on every Token Service node against the
  replica.
- A vault release and a stored-content read succeed on the reference workload.
- Elapsed time from the first failed renewal to the first successful renewal
  is recorded; the target is 15 minutes.

## Drill

On every release a fault-injection drill is required to fail the key manager
dependency once and prove the row of the dependency table that describes it
(`OPS-087`). No release-pipeline fault-injection job fails the key manager
yet (see Dependency Failure Behaviour in
[docs/deployment.md](../deployment.md#dependency-failure-behaviour)). The
nearest are two in-process tests in `tatarus-tokend`
(`crates/tatarus-tokend/tests/working_key.rs`):
`a_replacement_the_key_manager_refuses_changes_nothing_and_is_tried_again`
(the key in use is unchanged, minting and health continue, and the
replacement is tried again) and
`a_service_that_is_never_given_a_new_key_stops_minting_when_the_first_ends_and_health_warns_first`.
They cover the signing half of the key manager row. They fail no deployed key
manager, leave no receipt and do not rehearse a failover. The
yearly key ceremony rehearsal (`OPS-103`) proves that the custodian quorum can
assemble and that the ceremony script works. It does not rehearse the
failover, and no drill in this repository does, so record the absent failover
rehearsal as a gap against `OPS-087`.

## Not yet automated

Remote key manager integration, failover and provider telemetry require
deployment-specific controls (`RMP-017`). The software store supports
local evaluation. It cannot exercise a regional failover, and no
release-pipeline fault-injection drill for the key manager exists yet.
