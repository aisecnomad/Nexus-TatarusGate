# Recover tree state after a node key compromise

Platform security owns quarantine and the compromise start time. The Token
Service operator owns the inventory, write fence and publication. This
procedure describes the Rust recovery API. It requires a trusted recovery
process with incident storage independent of the compromised node.

1. Isolate the workload. Revoke the old SVID and remove its enrollment grant.
   Fence new mints, state updates and dispatch on the affected trees. Record
   the earliest plausible compromise time and the independently retained
   certificate chain. If the interval is uncertain keep the trees blocked.
2. Load the existing node revocation list from a private, durable directory
   on a local Unix filesystem. Provision it before the first incident. Keep
   an independently witnessed copy and check it on restore. A missing or
   damaged list during recovery is a stop condition. Never replace it with
   an empty list. All writers must use the same directory lock.
3. For one tenant and node key, take a frozen inventory of active transaction
   IDs. Independently query the Token Service for the rows and join them to
   the pre-incident ledger or Receipt WAL observations. Bind both reads to
   the same tenant and fence. The record format does not carry the tenant.
   Do not infer the inventory, subject, counter, epoch or observation time
   from the old node's signed state.
4. Enroll a fresh key under the same SPIFFE ID on a trusted pod. Call
   `tatarus_node_state::revoke_and_recover_node` with the old chain, incident
   time, `RecoverySnapshot`, new signer, pinned roots, list path and trusted
   current time. The routine persists the old key and serial before rebuilding.
   It requires an exact inventory match, verifies every new signature and
   marks every recovered tree tainted. For a confirmed empty inventory use
   the revocation-only operation on `NodeKeyRevocationList` and verify its
   persisted contents. No re-signing batch is expected in that case.
5. Distribute the revocation first. Require every serving verifier to reject
   the old key. Keep disconnected verifiers out of service. Under the same
   fence, recheck current revocations, verify the batch against current
   watermarks and publish all rows in one transaction conditional on the
   original generation. Confirm every tree was installed before unfreezing.

## Failures and recovery

On an error keep the fence. Reload the list and retain every revocation,
including a rename that survived a failed directory sync. Retry with the
same fenced snapshot and signer only after validating the fence and
confirming the previous generation did not commit. The successor epoch is
computed from the source record. If publication already committed, reconcile
that generation instead of advancing it again. Quarantine trees with no
trusted pre-incident observation, an exhausted epoch or an expired lifetime.
Require fresh authorization before admitting new trees. Do not roll back
revocations, reuse the old key or clear taint as part of recovery.

## Local check and operational evidence

```sh
cargo test --locked -p tatarus-node-state --test node_state_and_compromise -- --nocapture
```

The 128-tree test emits `local_recovery` and elapsed microseconds. It times
persistence, signing, independent reload, rejection of every original and
acceptance of every replacement. It uses test certificates and a local
filesystem. It excludes incident detection, quarantine, enrollment, snapshot
collection, distributed publication and propagation.

For RMP-046 record the candidate revision, tenant pseudonym, inventory and
recovery counts, failed verifiers, fencing generation and elapsed time
through the last verifier's acknowledgement. Report the full duration per
tenant against the 15-minute target. A local test cannot establish this
deployment result. Never record subject data or key material.

On 12 December 2026, three local runs of the release-mode test at
`9aa28f4d` on a shared Linux x86-64 AMD EPYC 9V74 host with Rust 1.100.0
reported 82,257, 85,476 and 78,180 microseconds for 128 trees per run.
All original signatures were refused after the persisted revocation.
Every replacement verified and retained taint. These are process-local
rehearsal times. Deployment recovery remains unmeasured.
