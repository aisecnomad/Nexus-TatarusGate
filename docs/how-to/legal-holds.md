# Place and lift compliance holds

One enrolled tenant compliance reviewer may place a hold. Two distinct
reviewers must approve lifting it. The original placement never counts as
a vote to lift. Workloads cannot vote. These rules resolve the authority
portion of OBS-Q16.

## Before accepting a request

Use a separate `LegalHoldRegister` per verified tenant. Resolve a stable
person ID from each authenticated reviewer session. Map multiple logins
for the same human to one ID. Never take an actor, tenant, timestamp or
permission from agent output or a caller's request body.

Configure `HoldAuthority` with the current compliance directory and an
independent trusted clock. Use `DenyAll` when the directory is unavailable.
A static `ActorAllowList` represents one pinned tenant roster. Discard
outstanding votes on roster changes and restart. Preserve the holds.

## Decisions

1. Call `place` with the exact subject and delegation-tree targets and a
   non-sensitive case reference. The register accepts up to 256 targets
   and 1,024 bytes of reason text. Retain the returned hold ID and receipt.
2. For a lift, show the case, tenant and exact targets to a reviewer.
   Call `endorse_lift` using that person's authenticated session. The hold
   remains active. A retry cannot extend the five-minute window.
3. A second person independently reviews the same case and calls `lift`.
   The register checks both reviewers against the directory again. A
   refused lift leaves both subject and tree protections intact. If the
   endorsement has expired, collect a fresh one.
4. Serialize changes with retention and erasure. Commit the register change
   and canonical receipt together in the embedding service before reporting
   success or permitting deletion. On a lost acknowledgement reconcile the
   durable state before retrying. Keep deletion paused on disagreement.

The next sweep may delete expired records only when no overlapping hold
remains. Run the same checks on restored backups. Keep holds in force if
any store cannot confirm the decision.

## Deployment and recovery

The v2 receipt commits to the tenant and, for lifts, both people and both
decision times. Upgrade readers before activating v2 writers. Retain v1
evidence for historical verification. Keep all outstanding holds active
during migration and collect fresh endorsements. On rollback pause erasure
and preserve the v2 journal. Never reinterpret a single vote as a release.

Monitor rejected votes, missing receipts and the count of protected records.
The register is an in-memory library. Durable storage, authentication and
propagation to each independent store are responsibilities of the embedding
service. Pause the affected deletion jobs until those integrations are verified.

Run the register and retention drill with

```sh
cargo test --locked -p tatarus-legal-hold --test legal_hold
```
