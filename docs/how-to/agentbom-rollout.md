# Stage AgentBOM enforcement by namespace

Use the controller's `reconcile.NewStagedReconciler` for namespaces moving
from signed inventory audit to enforcement. The deployment must provide
the controller process and wire this constructor into every publisher.
Keep existing strict namespaces on `AuditInventory: false`. Continue to use
[reviewed workload admission](reviewed-workload-admission.md) for Pods.
The rollout governs signed Registry promotion and xDS publication. It
does not weaken the Pod webhook.

## Commission the controller

1. Assign one fenced publisher per security domain. Provide a trusted
   `WorkloadReviews` service with signed decisions and durable failure
   recording. Keep enrollment, mode changes and telemetry outside Registry
   and workload requests.
2. For Linux single-host use, pass an operator-owned `os.OpenRoot` handle
   for a private local directory (0700) and the review service to
   `NewFileInventoryJournal`. Keep the handle open. Protect the directory
   against deletion, replacement and rollback. For replicated deployment
   provide an authoritative `InventoryJournal` with durable compare-and-swap,
   retained history and publisher fencing.
3. Set the security-owned review pin's `AuditInventory` flag only for each
   staged namespace. Run `EnrollInventory(namespace)` once at commissioning
   for each such namespace. Start the staged reconciler with the journal,
   authenticated discovery source, pins and last trusted Registry checkpoint.
   Missing or inconsistent state prevents startup. Never enroll on restart.
4. Verify that signed `inventory_refused` results produce durable audit
   failures. A builder refusal, missing or invalid review, unavailable log
   or failing discovery check still blocks publication. Resolve and review
   inventory failures before promotion.

## Promote and recover

After at least 14 days of uninterrupted audit on the current controller,
read the namespace version via `CurrentInventoryMode(namespace)` on the
reconciler. This serializes the read with promotion and rollback. Reading
the journal directly can contend with a transition. An authorized operator calls
`PromoteInventory(namespace, version, budget)` with a positive minimum request
count and a threshold in basis points (100 equals 1%). A restart resets an
unfinished audit interval. Enforced namespaces retain their version and
budget. Reconcile and publish again on each change. Existing downstream
snapshots require normal withdrawal or expiry.

Feed `ObserveInventory` from trusted availability telemetry scoped to the
current namespace and version. Start a fresh collection window after
`PromoteInventory` succeeds or the restarted controller confirms enforcement
from the journal. Discard buffered samples on either event. The journal
timestamp precedes the write and cannot prove when enforcement began.
Count only operational errors attributable to the rollout. Exclude backend
failures and policy refusals. The controller cannot verify attribution and
an unrelated outage could otherwise trigger an automatic downgrade. Supply
samples no older than one minute. Once both the request floor and error
threshold are met, the controller records a new audit version and restarts
the minimum interval. A successful call can therefore mean a rollback.
Check `CurrentInventoryMode` after each sample and on startup. Alert on every
transition from enforcement to audit, missed samples, sustained errors,
review refusals and failed journal operations. Reconcile alerts with durable
history when the publisher is fenced.
Absent telemetry leaves the current stage in force.

On a transition error or stale writer, stop publication and fence the old
process. Reload the authoritative history and Registry checkpoint before
retrying. The Linux journal syncs each append, refuses concurrent access
and limits history to 1 MiB per namespace. Monitor size and migrate before
the cap. Quarantine partial or corrupt files and restore the last confirmed
history under operator control. A static audit pin would reopen audit even
after promotion. The static constructor refuses an audit pin paired with an
inventory journal. Never strip the journal to work around a startup refusal.
For a static fallback, set every pin to strict enforcement before restarting.

An actual route withdrawal still goes out if a namespace loses its journal.
Check the snapshot digest and confirm proxy delivery. Routes owned by the
affected namespace are omitted. Retry with fresh authority after recovery.
Ordinary publication refuses a stale journal.

Run from the repository root on Linux.

```sh
cd controller
go vet ./...
go test -race -count=1 ./...
```

The tests use a controlled clock, signed Registry and workload reviews,
concurrent file writers and disposable histories. The deployment supplies
the security operator, fencing, review service and availability feed.
