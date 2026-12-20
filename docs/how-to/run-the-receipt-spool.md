# How to run the node's receipt spool

An enforcement point records every decision as a receipt in its own chain, and
the Audit Ledger keeps that chain (`OBS-037..039`). Receipts outside the first
class are written first to a spool on the node's own disk and shipped to the
ledger from there, so the request path never waits for the disk or the ledger,
and the ledger can be down without losing them (`OBS-058..064`, `DEP-162..164`).

`tatarus-receipt-spool` is that spool (`RMP-016`). This page says what it does,
how a node opens it, what the node must give it, what each alert means, what
to do after a restart, a crash or a new audit key, and what the tests show.

The processor opens this spool when started with `--security-adapters`.
Its `receipt_spool` configuration requires `directory`, `capacity`, `sealing_key`,
`ledger_socket` (an absolute Unix socket path) and `ledger_uid` (the receiver's
numeric UID). Provision a [trusted ledger receiver](receipt-ledger-socket.md)
and its protected socket separately. Verify delivery at the Audit Ledger before
admitting traffic. The receiver must acknowledge only durable records. A
missing or unresponsive receiver keeps receipts on the node until the spool
reaches its admission limit. The evaluation-only startup flag disables the
adapter. See [RS1](../kernel/known-limits.md#tatarus-receipt-spool).

## What it does

Three threads work behind one handle:

- **The recorder** is the request path's handle. `Recorder::record` checks the
  receipt (its stream, its date, its size), takes a place in the spool and
  hands the receipt to the writer. It returns at once; it never waits for the
  disk or the network (`OBS-060`). A spool that cannot take the receipt says
  so (`RecordError::Full`).
- **The writer** gives each receipt the next sequence number of the node's
  chain, signs it with the node's Ed25519 audit key, links it to the receipt
  before it, seals it with AES-256-GCM and appends it to the current segment
  file. Every 10 seconds (`CHECKPOINT_INTERVAL`) it signs an RFC 6962
  checkpoint over the whole chain. Receipts are written in groups and the file
  is synchronised before anything in it can be shipped: the ledger never holds
  a receipt that a crash could take back from the node.
- **The shipper** asks the ledger where its copy of the chain ends, sends what
  follows in chain order, and deletes the segment files the ledger holds
  entirely. When the ledger is down it keeps asking, with a wait that grows to
  a second, and the spool fills.
- **The monitor** reports the fill at 70%, 90% and 100% of the capacity
  (`OBS-061`).

A **graceful shutdown** (`Spool::shutdown`) stops taking receipts, writes the
ones accepted and a final checkpoint, delivers everything and only then closes
the stream to the ledger as flushed (`OBS-064`). It gives up at the deadline
you pass; the spool then keeps what it did not deliver, and the next run
delivers it.

The spool is a directory of segment files, each a sequence of frames: a
4-byte length and an AES-256-GCM sealed entry. The first entry of a segment is
a header with the state of the chain where the segment starts, so that once
the ledger holds the older segments they can be deleted and the chain still
continues from the newest header. Every frame is bound to the stream, the
segment and its place in it: a frame moved, reordered or copied into another
node's spool does not open (`DAT-170`).

## What the node must give it

```rust
use std::sync::Arc;
use tatarus_receipt_spool::{Spool, SpoolConfig};

let config = SpoolConfig::new(spool_dir, stream.clone(), 100_000);
let spool = Spool::open(config, sealing_key, audit_key, clock, link, observer)?;
let recorder = spool.recorder();
```

| Argument | What it is | What to watch |
| --- | --- | --- |
| `config.directory` | The spool's own directory. Created with mode `0700` if missing. Must be a plain directory only its owner can use, and not another process's: the spool locks it. | Put it on a volume that survives a restart of the process, or `RMP-016` does not hold. Whether it must survive a replacement of the pod is open (`DEP-Q1`). |
| `config.stream` | The `(node_id, pod_uid)` replica whose chain this is. Every receipt must name it. | One directory per stream. A directory of another stream does not open (`WrongKey`). |
| `config.capacity` | How many entries, receipts and checkpoints, the spool may hold that the ledger does not yet hold, counting receipts accepted and not yet written. The 70%, 90% and full levels are measured against it. The final checkpoint of a shutdown has one place beyond it. | The specification gives no figure (`OBS-Q9`). It is a count, not a size: a disk that fills first stops the writer (`RS3`, `RS9`). |
| `config.max_queued` | Receipts accepted and not yet written: the memory the spool may use while the disk is slow. Default 4,096. | Past it, `record` returns `Full` even with room in the spool. |
| `config.segment_bytes` | The size at which the writer starts a new segment file. Default 4 MiB; at least 64 KiB, at most 256 MiB. | Smaller segments are deleted sooner. Rotation happens between batches, so the last batch can carry a segment over this threshold. Recovery scans one frame at a time. Keep the capacity well above the entries one segment holds: after a restart, a segment's delivered entries count as fill until the ledger is asked (`RS9`). |
| `config.batch_receipts` | The most receipts signed and synchronised together. Default 256. | One group commit is what a crash can lose (`RS3`). |
| `config.retry_after` | How long a refused high-impact caller is asked to wait, in whole seconds. Default 10 s. | Returned in `Admission::Refuse`. |
| `sealing_key` | The AES-256 key every frame is sealed with (`DAT-170`). | Give the same key each time the node opens its spool. The crate does not seal it to the node (`RS2`). |
| `audit_key` | The node's enrolled Ed25519 audit key (`Arc<dyn Signer>`). | Enrol it with the ledger first. A receipt dated before the spool opened is refused, and a key that is not Ed25519 is refused at `open`. |
| `clock` | The node's clock (`Arc<dyn Clock>`). | The ledger refuses a receipt dated more than 60 s ahead of its own clock; so does the recorder, against the node's. |
| `link` | The node's stream to the ledger, your `LedgerLink`. | See below. Each call must end within a bounded time. |
| `observer` | Where alerts go (`SpoolObserver`), or `NoObserver`. | Called from the spool's threads: return promptly. |

### The ledger link

`LedgerLink` is the only thing between the spool and the ledger, and no
network form of it exists yet (`RS1`). It has three methods:

- `position()`: how many receipts and how many checkpoints the ledger holds
  for this stream. The shipper asks this when it connects and after every
  failed delivery, and sends only what follows.
- `deliver(entries)`: entries in chain order. `Ok` means the ledger holds every
  one durably. On a failure some may have arrived; the shipper asks the
  position again before it sends again, so a receipt is never sent twice to a
  ledger that holds it.
- `close_flushed()`: the node flushed its spool; the ledger records no gap.

Against `tatarus_audit_ledger::AuditLedger`, which the tests do in process:
a receipt goes to `append_receipt`; when that fails with
`OpenGapBlocksLiveAppend`, because the ledger saw the node's last connection
end without a flush, the same receipt goes to `recover_spool_gap_instance`,
which closes the gap (`OBS-067`); a checkpoint goes to `submit_checkpoint`;
`position` is `chain_len_for_instance` and the number of checkpoints stored or
quarantined; `close_flushed` is `close_stream_flushed_instance`. A ledger that
cannot be reached is `LinkError::Unavailable`; anything it refuses is
`LinkError::Refused` with its reason.

### High-impact calls

`Recorder::admit_high_impact` says whether a high-impact call may go ahead:
not while the spool is full, closed or failed (`OBS-062`, `DEP-164`). The
caller turns `Admission::Refuse { retry_after_secs }` into a `503` with
`Retry-After` and sends nothing to the backend. The spool does not know what a
high-impact call is, and it records no gap marker for the receipts a full
spool refuses (`OBS-063`, `RS4`).

## What each alert means

| Alert | Meaning | Do now |
| --- | --- | --- |
| `Fill { level: Warning }` | 70% of the capacity is used (`OBS-061`). | Look at the ledger and the link. |
| `Fill { level: Critical }` | 90%. | The next step is a full spool. |
| `Fill { level: Full }` | Receipts are refused (`RecordError::Full`) and high-impact calls are refused. | Restore the ledger. Traffic that is not high-impact continues without a record (`RS4`). |
| `Fill { level: Normal }` | Back under 70%. | — |
| `LedgerUnreachable` / `LedgerReachable` | The link returned `Unavailable`; the spool keeps everything and retries. | — |
| `LedgerRefused { reason }` | The ledger refused an entry. Shipping stops at it and is retried every 5 s. Nothing after it ships. | Read the reason. A receipt the ledger refuses for good blocks the chain until the ledger side is repaired (`RS7`). |
| `LedgerDiverged { ledger_receipts, spool_receipts }` | The ledger holds more of this stream than the spool wrote, or lacks what the spool no longer has. Nothing ships. | The spool directory is not the one the ledger knows (a fresh directory for a stream the ledger has seen), or something else wrote as this stream. Investigate; do not delete either side. |
| `WriterFailed { reason }` | An I/O, sealing or signing error or an unwinding panic stopped the writer. Admission stops and durable entries still ship. A process abort cannot emit this alert. | Check the final checkpoint even if no receipts were lost. Restart after fixing the cause. Monitor process exits separately (`RS3`, `RS12`). |
| `Unreadable { reason }` | A segment could not be read for shipping. | Stop the node and read the spool with `read_spool`. |
| `ReceiptsLost { count }` | Receipts that were accepted will never reach the ledger. | Record the count in the incident. |

`Spool::status()` gives the same in a snapshot: fill, level, receipts and
checkpoints written, where the ledger's copy ends, lost, and the link's state.

## Restart, crash, new key

**A restart with the same key.** Open the spool on the same directory. What
the ledger does not hold is shipped first; the chain continues. If the ledger
saw the connection end without a flush and opened a gap, the first undelivered
receipt closes it (through your link's gap recovery, as above). If nothing was
undelivered, no receipt closes the gap until the node records one: the ledger
refuses `close_flushed` while the gap is open, so a node that restarts after a
crash and records nothing before its next shutdown cannot flush that shutdown
(`OBS-063` has no gap marker, `RS4`).

**A crash.** A frame that a crash left partly written at the end of the last
segment is cut on the next `open`; `read_spool` ignores it. Receipts accepted
and not yet synchronised at the crash are lost: one group commit at most
(`RS3`). A frame anywhere else that does not open is damage, and the spool
refuses to open (`SpoolError::Damaged` names the segment and the byte): keep
the directory for investigation and read what precedes the damage with
`read_spool`. A crash between a compaction's new segment and the removal of
the old ones is not damage: the next `open` reads both and compacts again
(`RS8`).

**A new audit key after a flushed shutdown.** The directory holds only the
chain's end. Enrol the new key with the ledger as a rotation and open the
spool with it: the chain continues under the new key, receipts and checkpoints
numbered on.

**A new audit key after a crash**, with entries of the old key still in the
spool: `open` fails with `SpoolError::Backlog`, because the ledger takes
receipts and checkpoints only under the active key and the new key cannot
sign the old entries (with `SpoolError::LedgerUnavailable` while the ledger
cannot be asked whether it holds them: open it again once it can). Read the
spool while nothing runs and give the ledger the receipts after the last one
it holds:

```rust
use tatarus_receipt_spool::{Spooled, read_spool};

let spooled = read_spool(&spool_dir, &stream, &sealing_key)?;
let receipts: Vec<_> = spooled
    .into_iter()
    .filter_map(|entry| match entry {
        Spooled::Receipt(receipt) => Some(receipt),
        Spooled::Checkpoint(_) => None,
    })
    .collect();
// Keep those with seq > ledger.chain_len_for_instance(&stream), then:
ledger.recover_spool_gap_instance(&stream, &receipts, &roots, now)?;
```

Then open the spool again: it asks the ledger's position, finds every receipt
held, drops the old key's entries, and continues the chain under the new key
with the ledger's checkpoint count. The old key's undelivered checkpoints are
dropped; the ledger will never take them, and its lag alert is their only
trace. The next checkpoint is signed no earlier than the last one the old key
signed, whatever the node's clock reads (`RS8`). A ledger that holds more
checkpoints than the spool wrote, with the same receipts, is
`SpoolError::CheckpointsAhead`: something else signed as this stream, and the
spool is not continued.

**Never rotate the key while the spool runs.** The ledger retires the old key
at the rotation and refuses what the spool goes on signing with it, live and
in gap recovery alike: those receipts are lost for good and the chain is
blocked at the first of them (`RS8`). Shut down, enrol, open.

**Reading a spool without the node.** `read_spool(directory, stream, key)`
returns every receipt and checkpoint in order, for an operator or for the
ledger's gap recovery. It refuses a directory another process has open, one
that others can read, and one that does not open under the key for the
stream.

## What the tests show

The crate's tests run a spool against an `AuditLedger` in the same process,
with a clock that moves only when told to. They show: 1,000 receipts recorded
while the ledger is unreachable are in the spool, readable, and the ledger has
none; all arrive once it is back, verify, and leave no gap (`DEP-162`); a
graceful shutdown's final checkpoint covers every receipt and the stream is
closed as flushed only after (`OBS-064`); a shutdown the ledger misses keeps
the undelivered entries and the next run delivers them and closes the ledger's
gap; a receipt survives a drop without a flush and is read back and delivered
(`RMP-016`); records return at once while the writer is held and the ledger is
down, and the queue takes exactly its limit (`OBS-060`); the fill is reported
at each level and a full spool refuses receipts and high-impact calls
(`OBS-061`, `OBS-062`, `DEP-164`), and a full spool still writes its final
checkpoint at shutdown (`OBS-064`); a checkpoint spooled through an outage is
marked late and a prompt one is not (`DEP-163`); a delivery cut off half way
continues from the ledger's position without a refusal, so without sending a
receipt twice; a refused entry stays and is retried; a copy of the spool shows
nothing in the clear and opens under neither another key nor another stream
(`DAT-170`); a torn tail is cut and the chain continues; delivered segments
are deleted; a new key continues the chain after a flush and is refused a
backlog until the ledger holds its receipts, with the ledger unreachable
reported as such; a crash between a compaction and the removal of the old
segments is recovered; a node whose clock is behind the ledger's last
checkpoint signs its next one no earlier; a ledger ahead of the spool is
reported and not continued; a receipt the ledger would refuse is refused at
the door; a panic on a spool thread does not hang the shutdown; the directory
is locked and must be private.

Not shown: a node process, a network link, a real slow disk, a `503` on the
wire, or a backend receiving nothing. The `LedgerLink` the tests use is in
process. See `RS1` to `RS12`.

```bash
cargo test -p tatarus-receipt-spool
```
