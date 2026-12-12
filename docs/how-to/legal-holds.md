# Legal holds

| | |
|---|---|
| Trigger | A hold is requested for a data subject or a delegation tree, or an existing hold is to be lifted (`OBS-110`) |
| Owner | Platform security, with the authority that requests the hold; which role may place or lift one is open in the specification (`OBS-Q16`) |
| Target | The hold is in force before the next retention run, and its receipt is durable before the hold exists |
| What stops while it runs | Deletion for the subjects and trees the hold names: retention keeps their receipts, approvals and assertions past 400 days and their request logs past 30, and an erasure request for a held subject is suspended. Nothing else changes; the held subjects' calls keep running |

A hold is a register entry, a receipt and a question the retention sweep
asks. `tatarus-legal-hold` holds the register
(`LegalHoldRegister`), writes the receipts (`HoldReceipt`, RFC 8785 bytes
with a SHA-256 digest) and runs the sweep (`retention_filter`). The
embedding service supplies the authority (`HoldAuthority`), the durable
store for the receipts and the records to sweep.

## Steps

### Place a hold

1. Record the request: who asks, which subjects (as their opaque `sub`) and
   which trees (`txn`), and why. The reason is kept in the receipt, bounded
   at 1024 bytes.
2. Place the hold as the authorised actor. The register refuses an actor the
   `HoldAuthority` port does not allow, an empty target list, more than 256
   targets, or a register at its capacity of 65,536 holds, and changes
   nothing when it refuses.

   ```bash
   tatarus-hold place --actor "$PERSON" --subject "$SUB" --tree "$TXN" --reason "$REASON" --receipts "$RECEIPT_DIR"
   ```

3. Append the `placed` receipt to the audit ledger as an administrative
   action whose payload digest is the receipt digest, with the canonical
   bytes kept beside it. The register has already produced bytes and digest
   before it changed; a hold whose receipt cannot be written is rolled back,
   so a hold never silently exists.
4. Confirm the next retention run keeps the held records: its report lists
   each kept record with `Held(hold-N)`.

### Lift a hold

1. Lift as an authorised actor. Lifting a lifted or unknown hold is refused.

   ```bash
   tatarus-hold lift --actor "$PERSON" --hold "$HOLD_ID" --receipts "$RECEIPT_DIR"
   ```

2. Append the `lifted` receipt as in step 3 above.
3. Nothing is deleted by the lift. The next retention run deletes what the
   hold protected and that is past its period, and a suspended erasure for
   the subject resumes when the memory guard next asks `is_held`.

## Exit check

- The receipt for the placement or the lift is in the ledger, and its digest
  equals the SHA-256 of the canonical bytes stored beside it.
- For a placement: a retention run on a copy of the records reports the
  named subject's and tree's records as kept with the hold's id, and nothing
  else of the same age as kept.
- For a lift: the next retention run reports those records deleted.

## Drill

With the retention job's own test, on every release: the OBS-110 scenario in
`crates/tatarus-legal-hold/tests/legal_hold.rs` places a hold, moves the
clock past 400 days, lifts, and sweeps again.

```sh
cargo test --locked -p tatarus-legal-hold --test legal_hold
```

## Not yet automated

`tatarus-hold` is the operator command this runbook names over
`LegalHoldRegister::place` and `lift`; the library exists, the command does
not. The retention jobs of the audit ledger and the Token Service do not yet
call `retention_filter`, and the memory guard's erasure orchestrator does
not yet consult `is_held`; each is tracked against `OBS-110`. Until then a
hold is enforced by pausing the retention job for the affected store, and
the drill records that it was.
