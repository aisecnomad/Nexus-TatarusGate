# Runbooks

One file per row of the runbook table in the specification
([Operations > Runbooks](../spec/architecture.md#runbooks)). Each states its
trigger, its owner, its target, what stops while it runs, its steps and its
exit check (`OPS-045`, `OPS-082`).

| Runbook | Owner | Target | Requirements |
|---|---|---|---|
| [Suspected compromise of an enforcement point](suspected-compromise-of-an-enforcement-point.md) | Platform security on-call | Contained in 5 minutes; state re-signed in 15 minutes per tenant | `OPS-048` to `OPS-052` |
| [Tenant re-key](tenant-re-key.md) | Two key custodians and platform security | 1 hour | `OPS-053` to `OPS-055` |
| [Emergency issuer re-key](emergency-issuer-re-key.md) | Two key custodians and the incident commander | 1 hour | `OPS-056`, `OPS-057` |
| [Revocation partition](revocation-partition.md) | Platform on-call | A decision within 15 minutes | `OPS-058`, `OPS-059` |
| [Key manager outage](key-manager-outage.md) | Platform on-call and a key custodian | Second region serving within 15 minutes | `OPS-060`, `OPS-061` |
| [Database failover](database-failover.md) | Automatic, then platform on-call | 60 seconds | `OPS-062`, `OPS-063` |
| [Regional failover](regional-failover.md) | Incident commander | Traffic moved in 15 minutes; stores restored in 30 minutes | `OPS-064` to `OPS-066` |
| [Approval flood](approval-flood.md) | Security operations with the rota lead | Source identified and quarantined in 10 minutes | `OPS-067`, `OPS-068` |
| [Approver compromise or lost authenticator](approver-compromise-or-lost-authenticator.md) | Platform security on-call | Pending approvals voided in 5 minutes | `OPS-069`, `OPS-070` |
| [Tool drift](tool-drift.md) | The tool's owner and a security reviewer | Triage within one working day | `OPS-071`, `OPS-072` |
| [Vulnerable component sweep](vulnerable-component-sweep.md) | Supply-chain security | Affected backends listed and quarantined in 30 minutes | `OPS-073`, `OPS-074` |
| [Release-pipeline compromise, upstream or own](release-pipeline-compromise-upstream-or-own.md) | Release engineering and platform security | Running fleet verified in 1 hour | `OPS-075` to `OPS-077` |
| [Deep-path outage](deep-path-outage.md) | Platform on-call | Capacity restored or auditor swapped in 30 minutes | `OPS-078`, `OPS-079` |
| [Clock fault](clock-fault.md) | Platform on-call | Node drained in 5 minutes | `OPS-080`, `OPS-081` |

## Read this first

Two facts limit what these runbooks can do today. Each runbook repeats the
part that applies to it.

**Only `tatarusctl` is built, and no request path reads the kill list yet.**
`tatarusctl` is the one program in the repository. The decision path that
would refuse a revoked request is a library (`tatarus-pep`, which
`tatarus-envoy` adapts for Envoy): it checks a revocation view it is given,
but no deployed gateway runs it yet, and nothing but `tatarusctl` reads the
authority's list (deviation D1). The Token Service, the Audit Ledger, the
Approval Broker and Verifier, and the Kubernetes packaging are not built
either ([deviations](../kernel/deviations.md)). A `tatarusctl kill` writes a
signed, numbered entry that `tatarusctl watch` sees, but no gateway or Token
Service refuses a request because of it. The runbooks
still issue kills, because the list is the record that enforcement will read.
Until then, they stop traffic with the moves the specification allows when
the controller is missing
([When parts are missing](../spec/architecture.md#when-parts-are-missing)):
delete the workload's SPIRE registration, apply a deny network policy, or
scale the workload to zero.

Many other actions in the specification have no command yet, such as
re-signing a tree's state, partition mode, voiding pending approvals and
quarantining a backend in the Registry. A runbook does not pretend otherwise.
Such a step is marked `Not yet available:` and says what to do instead, so the
on-call engineer knows where the procedure depends on people rather than on a
tool.

**The targets are unconfirmed.** Every time in these files is a target. A
drill confirms each one (`OPS-046`). No drill has run yet, so every runbook's
drill record says `Unconfirmed:`. When a drill misses a target, the steps are
fixed or the target is changed, in the specification and here. A missed target
is never left standing (`OPS-047`).

## How a runbook is laid out

Every runbook has these sections, in this order:

1. **Trigger**, **Owner**, **Target** and **What stops while it runs.** Each
   opens with the text of the specification's table, word for word, so the
   file and the table cannot drift apart. A paragraph after it may explain.
   "What stops" comes before the steps on purpose: it is the question an
   on-call engineer faces before acting (`OPS-082`).
2. **Steps**, numbered. Each step is one of three kinds:
   - a command block to run as written, after setting the variables below;
   - `Manual:` a decision or a message that no command makes;
   - `Not yet available:` an action no command performs yet, with what to do
     instead.
3. **Exit check**: how to show the runbook is complete.
4. **Drill record**: `Unconfirmed:` until a drill measures the target, then
   `Confirmed:` with the date and the measured time. Its table gets a row
   for every drill: the date, where it ran, who ran it, the measured times
   and a link to the record (`RMP-073`).

## Before you run a command

The commands use shell variables for values that change per incident and per
deployment. Set them in the shell you run the runbook from:

```bash
umask 077                                          # files saved below stay readable by the tool
export AUTHORITY_DIR=/var/lib/tatarus/revocation   # the directory `tatarusctl serve --dir` uses
export CLUSTER=cluster-a                           # the cluster that authority serves
export AUTHORITY_KEY=/etc/tatarus/revocation.pub   # pinned public key of the revocation authority
export FRESHNESS_KEY=/etc/tatarus/freshness.pub    # pinned public key for freshness heartbeats
export REVOCATION_CHECKPOINT=/var/lib/tatarus/checkpoints/latest.json   # the cluster's last retained head
export OPERATOR=oncall:your-name                   # recorded as the owner of each kill
export EVIDENCE_DIR="$HOME/incident-$(date -u +%Y%m%dT%H%MZ)"
mkdir -p "$EVIDENCE_DIR"
```

The values above are examples; use your deployment's. A runbook sets the
variables of its own incident in its first step. `REVOCATION_CHECKPOINT` is
a copy of the head that the last incident or drill saved and stored away
from the authority's host: fetch it from that store, not from the host
itself, which a fault may have rolled back. A cluster that has never saved
a head has nothing to pin: leave `--checkpoint` out that once, and record
that the head was not pinned. `OPERATOR`, tenants,
selector values and reason codes must be identifiers the revocation authority
accepts: 1 to 256 letters, digits and the characters `._:/-`. A SPIFFE ID
passes.

`tatarusctl` refuses to read a key, a checkpoint or a receipt spool that is
not owned by the account running it, or that group or others can write. A
public key is the raw 32 bytes. That is why the shell above sets `umask 077`,
and why the runbooks copy a spool with `install -m 0600` before verifying it.

`tatarusctl kill`, `revocation-checkpoint` and `watch --dir` talk to the
authority over its private Unix sockets in `$AUTHORITY_DIR`, so they run on
the authority's host, as a user that can reach that directory. `watch
--network-config` runs from anywhere that has a watcher configuration
([Phase 0](../phase-0.md)). Every kill names one tenant: a kill that must
cover several tenants is issued once per tenant. `watch` never exits on its
own, so the runbooks bound it with `timeout` and read the last line it wrote.

## Checking the runbooks

```bash
python3 tools/ci/check_runbooks.py
```

It fails when a runbook drifts from the specification's table, lacks a
section, has a step that is neither a command nor marked, or names a
`tatarusctl` subcommand, flag, selector kind or identifier the tool or the
revocation authority would refuse. It checks a `tatarusctl` command wherever
it stands in a line, including after `&&` or behind `timeout`. Verified CI
runs the same check through `python3 -m unittest discover -s tools/ci/tests`.

## Security considerations

- **A kill is not undone by these runbooks.** No `tatarusctl` command lifts a
  kill; the specification's two-person lift is not built. Check the selector
  (tenant, kind, value) before you run one: when enforcement reads the list, a
  kill on the wrong selector will stop the wrong traffic until two people lift
  it. For the same reason, a runbook whose action must be undone later, such
  as quarantining a backend until it is patched, does not use a kill.
- **Preserve evidence before you remove anything.** The node-compromise
  runbook isolates the node rather than deleting it, and copies and verifies
  its receipt spool against its enrolled key before the pod is removed. Every
  runbook that kills keeps each signed kill record and then the verified
  revocation head in `$EVIDENCE_DIR`. A deleted pod cannot be examined.
- **Keys stay where they are.** Never copy a private key into the incident
  directory, a ticket or a chat. The commands here take public keys; the only
  signing keys named are the authority's own, used on its own host to restart
  it.
- **Treat what a suspect component reports as untrusted.** A compromised
  node's logs, status and receipts can lie: its receipts are signed with the
  key it may have lost. The runbooks take keys from your own record of
  enrolled keys, never from the node, rely on the revocation authority's
  signed records, and treat a list drawn from a suspect node's receipts as a
  lower bound.
