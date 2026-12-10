# Key manager outage

> **Today:** TatarusGate has no key manager adapter: only the software key
> store is built (deviation D9), so no TatarusGate command takes part in this
> runbook ([Read this first](README.md#read-this-first)). The failover itself
> happens in the key manager product.

## Trigger

A failed renewal of any working key

No alert exists yet: a failed renewal is an error returned by the library
(`KeyManagerError` in `tatarus-crypto`), and nothing raises it to a person.
Until it does, start this runbook on any report that a Token Service working
key, a data key or another key renewal failed against the key manager.

## Owner

Platform on-call and a key custodian

The platform on-call cannot be the key custodian. The custodian performs
anything the key manager's quorum governs.

## Target

Service from the second region's replica within 15 minutes

The clock starts at the first failed renewal. Data keys are cached for 15
minutes, so the target leaves no margin over that cache (`OPS-Q12`): treat
the first minutes as the whole budget.

## What stops while it runs

Nothing for 15 minutes. Then vault releases and stored-content reads

Signing goes on for up to 12 hours on keys already issued, ledger
checkpoints and verification go on indefinitely, and nothing else stops
([When the key manager is unavailable](../spec/architecture.md#when-the-key-manager-is-unavailable)).
After 15 minutes, vault releases and stored-content reads fail as dependency
failures until the key manager answers again.

## Steps

1. Record the start, from the first failed renewal if its time is known.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Manual: write down which key's renewal failed, when, and the error. Check
   the key manager provider's own status page and the network path from the
   failing service to the key manager's endpoint.

3. Not yet available: pointing TatarusGate at the second region's replica.
   No adapter exists, so nothing in TatarusGate can choose a replica.
   Instead, the custodian fails over in the key manager product itself (a
   multi-region key replica, or the second HSM of the pair), and the platform
   on-call points each service that uses the key manager at the replica by
   the deployment's own configuration. Record the time of each.

4. Manual: at 15 minutes, if no replica serves, tell the tenants' on-call
   contacts that vault releases and stored-content reads fail until it does,
   and that nothing else is affected.

## Exit check

A renewal of the key that failed succeeds against the second region's
replica, within 15 minutes of the first failure. Record the key, the replica
and the time.

## Drill record

Unconfirmed: no drill has run. The fault-injection drill, one per dependency
and every release ([Drills](../deployment.md#drills)), covers the key
manager's row of the dependency table; no fault-injection test exists yet.
Record each run below (`OPS-046`); a miss changes the steps or the target
(`OPS-047`).

| Date | Where | Run by | Served from replica after | Target met | Record |
|---|---|---|---|---|---|
