# Key manager outage

| | |
|---|---|
| Trigger | A failed renewal of any working key (`OPS-060`) |
| Owner | Platform on-call and a key custodian |
| Target | The second region's replica of the key manager is serving within 15 minutes |
| What stops while it runs | Nothing for the first 15 minutes: every working key has at least that much lifetime left when its renewal is attempted. After that, vault releases and stored-content reads stop, in that order, as their keys expire |

Token issuance does not stop: the Token Service's working key is cached in
memory until its own expiry, and that expiry is longer than the 15-minute
target. Kills do not stop; they are signed with the revocation authority's
key, which the key manager does not hold.

## Steps

1. Confirm the failure is the key manager and not one caller. Two independent
   callers must fail against the primary before failing over.

   ```bash
   kubectl -n tatarus-trust logs deploy/tatarus-tokend --since=5m | grep -E 'rotate_working_key|RotationError'
   kubectl -n tatarus-trust logs deploy/tatarus-vault --since=5m | grep -E 'kms|unwrap' | tail -20
   ```

2. Page the key custodian. Failing the key manager over to the second region
   is a custodian action, because it changes which replica may release root
   key material.
3. Fail over. Point every key manager client at the second region's replica.
   The clients read the endpoint from the pinned configuration, so this is a
   configuration roll, not a code change.

   ```bash
   kubectl -n tatarus-trust set env deploy/tatarus-tokend TATARUS_KMS_ENDPOINT="$KMS_SECONDARY"
   kubectl -n tatarus-trust set env deploy/tatarus-vault  TATARUS_KMS_ENDPOINT="$KMS_SECONDARY"
   kubectl -n tatarus-trust rollout status deploy/tatarus-tokend --timeout=5m
   kubectl -n tatarus-trust rollout status deploy/tatarus-vault  --timeout=5m
   ```

4. Confirm renewal succeeds against the replica.

   ```bash
   kubectl -n tatarus-trust logs deploy/tatarus-tokend --since=2m | grep -c 'rotate_working_key.*ok'
   ```

5. When the primary returns, fail back during a quiet window, the same way.

## Exit check

- A working key renewal has succeeded on every Token Service node against the
  replica.
- A vault release and a stored-content read succeed on the reference workload.
- Elapsed time from the first failed renewal to the first successful renewal
  is recorded; the target is 15 minutes.

## Drill

On every release the fault-injection drill fails the key manager dependency
once and proves the row of the dependency table that describes it
(`OPS-087`). The failover itself is rehearsed with the key ceremony rehearsal
once a year (`OPS-103`).

## Not yet automated

The key manager is a chosen product (`RMP-017`), and this repository holds
the clients, not the manager. The environment variable name above is the
convention of the reference deployment; a deployment that names its endpoint
differently substitutes its own, and the drill records which.
