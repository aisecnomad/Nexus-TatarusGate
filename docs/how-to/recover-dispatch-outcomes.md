# Recover signed outcomes on the Release 1a gateway

The processing server opens `dispatch-outcomes` under its existing `--state-dir`.
Give each writer its own private persistent volume. Keep the same volume,
trust roots and writer identity across a process restart. The writer is
the workload and pod UID, or the workload and key if the certificate omits
the pod. A writer change needs a separate, planned handover after draining.
Reserve space for 4,096 frames of up to 64 KiB each plus a full replacement
generation and filesystem overhead. Monitor free space and the backlog.

Before dispatch, the recorder reserves one journal slot. Exhaustion stops
new recorded calls before the intent. After the backend responds, the
recorder signs the outcome and appends it and its certificate chain to the
local framed log before requesting WAL acknowledgement. Only a WAL quorum
counts as durable for the caller. Compaction reclaims capacity after quorum.
The service starts recovery on restart and waits one second between passes.
A pass resubmits each outstanding signed envelope to the WAL. An interrupted
pass can resend an acknowledged envelope. Replicas deduplicate by digest.

If a minority of replicas acknowledges an intent, the call is refused.
The journal retains the signed `not_sent` outcome to close that intent.
With zero acknowledgements, there may be no intent to close, so the
recorder leaves any unconfirmed copy for reconciliation.

## Respond to an unrecorded outcome

1. Preserve the business response and the `x-tatarus-operation` value when
   `x-tatarus-outcome-record` is `unrecorded`. Gate 8 can still withhold the
   response. This signal concerns recording alone. Never repeat a tool
   action based on it. A disconnected caller may receive no signal.
2. Restore WAL connectivity and monitor `signed outcomes awaiting WAL quorum`
   on stderr. Inspect the operation in the [replica union](reconcile-replicas.md)
   and independently check the connector's backend. Continue reconciliation
   until the observed effect and the signed records agree.
3. If signing failed, the process stopped before staging, storage failed, a
   tail was repaired, or a replica refuses an expired chain, preserve the
   journal and investigate the outstanding intent. A storage failure stops
   new admissions. A malformed complete entry or a different writer blocks
   startup. Do not erase the directory, replace a signature or infer success
   from an empty backlog.

## Resolve a blocked write

The buffered gateway requires an approved write to carry a nonempty string
at its registered idempotency argument. The intent binds the digest of the
canonical value. Preserve the original key privately at the connector. Do
not put the key or tool arguments in an incident ticket.

Within one processor the authenticated tenant and delegation tree form the
dependency boundary. An earlier open call blocks the next write before it
can reserve budget or reach the backend. Reads and other trees remain
subject to their own policies. A confirmed success or rejection closes the
write after WAL quorum and, when configured, local receipt sync. A timeout,
lost reply, failed receipt or unconfirmed WAL append leaves the operation
open. Treat it as unresolved even if the caller received a valid result.
The local accounting snapshot preserves that hold across a restart. This
does not coordinate replicas, separate trees or processors with new state.
Run with persistent accounting and the receipt spool for qualification.

The gateway on-call owns reconciliation. Route unresolved-operation logs
to that rotation and escalate within five minutes of detection, using
`escalate_by_ms` (Unix milliseconds). The deadline never releases a hold.
After a crash, check open accounting entries against outstanding intents
even when there was no alert.

1. Pause writes and retain the original state, trust roots and writer
   identity. Match the tenant, operation, transaction and idempotency digest
   to the signed intent, grant, approval use, mint record and backend journal.
2. Restore quorum and verify the signed outcome and receipt against the
   backend evidence. A replayed WAL record alone cannot release a hold.
   Obtain independent review and retain the evidence and reviewer decision.
   If evidence is missing or inconsistent, keep the operation open.
3. For a confirmed result only, stop the processor and use a trusted offline
   embedding of the same configured engine. Reopen the original directory
   with `SharedEngine::enable_local_accounting(path, false)`. Through
   `SharedEngine::with`, call `DecisionEngine::close_tenant_operation` with
   that tenant and operation, `Outcome::Committed` or `Outcome::Rejected`,
   and the verified charge or `None` for the reservation. Require `Ok(true)`
   and verify the persisted state before resuming traffic. There is no
   network override or automatic timeout. Never reset accounting or replay
   the write to clear a hold.

## Check before qualifying RC-7

The [stock Envoy write rehearsal](qualify-the-read-pilot.md) cuts off outcome
acknowledgements after the approved note reaches disk. The caller observes
the operation ID and the unrecorded outcome header. After the pilot closes
the gateway, it reopens the writer's journal, restores quorum and checks the
replayed digest against the original. It also reopens the backend and checks
the single note against that operation. WAL transport in this test is in process.

Run the component and backend process checks from the repository root.

```sh
cargo test --locked -p tatarus-engine --test shared_engine gateway
cargo test --locked -p tatarus-extproc-server --lib a_write_confirmation
cargo test --locked -p tatarus-extproc-server --test token_exchange an_unrecorded_write
cargo test --locked -p tatarus-dispatch-record --test dispatch_record
cargo test --locked -p tatarus-extproc-server --test server_path
cargo test --locked -p tatarus-connector --test backend_restart
```

| Check | Test ID |
| --- | --- |
| Lost quorum, restart and restored acknowledgement | `tatarus-dispatch-record::dispatch_record::a_restart_retries_the_signed_outcome_without_repeating_the_effect` |
| Refused intent with a minority or zero acknowledgements | `tatarus-dispatch-record::dispatch_record::restart_closes_a_confirmed_minority_intent_but_creates_no_orphan_on_total_outage` |
| Signer rotation on a pre-existing recorder | `tatarus-dispatch-record::dispatch_record::earlier_recorder_clones_cannot_rotate_a_journal_to_another_writer` |
| Crash between quorum and journal compaction | `tatarus-dispatch-record::dispatch_record::a_crash_after_quorum_before_compaction_replays_the_exact_same_digest` |
| Backend process killed after acknowledging an annotation, then restarted on the same store; the commit and one note survive an exact retry | `tatarus-connector::backend_restart::an_acknowledged_annotation_survives_a_backend_process_restart_exactly_once` |
| Capacity accounted for before the intent | `tatarus-dispatch-record::dispatch_record::exhausted_outcome_capacity_stops_dispatch_before_the_intent` |
| Caller signal on delivered and withheld responses | `tatarus-extproc-server::server_path::a_failed_outcome_append_marks_both_release_and_withhold_replies` |

The service binary enables the journal. Library embedders must attach it
and schedule recovery explicitly.

On the selected deployment, capture the immutable candidate identity and
the client, connector, WAL and backend observations for one reversible
annotation. Observe both restored quorum and a process restart using the
same volume. Confirm one backend effect, unchanged operation and digest,
the caller signal through stock Envoy, and a closed reconciliation record.
Measure the added local sync cost under representative load. Record the
results and limitations under RC-7 and RC-10. This procedure grants no
deployment qualification.
