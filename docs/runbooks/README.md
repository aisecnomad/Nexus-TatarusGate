# Runbooks

One file per row of the runbook table in the specification
([Operations > Runbooks](../spec/architecture.md#runbooks)). Each states its
trigger, its owner, its target, what stops while it runs, its steps and its
exit check (`OPS-045`, `OPS-082`).

| Runbook | Owner | Target | Requirements |
|---|---|---|---|
| [Suspected compromise of an enforcement point](suspected-compromise-of-an-enforcement-point.md) | Platform security on-call | Contained in 5 minutes: the node's SVID and audit key are revoked and the node is drained. State re-signed in 15 minutes per tenant | `OPS-048` to `OPS-052` |
| [Tenant re-key](tenant-re-key.md) | Two key custodians and platform security | 1 hour | `OPS-053` to `OPS-055` |
| [Emergency issuer re-key](emergency-issuer-re-key.md) | Two key custodians and the incident commander | 1 hour | `OPS-056`, `OPS-057` |
| [Revocation partition](revocation-partition.md) | Platform on-call | A decision within 15 minutes: repair, fail over, or ask two administrators for partition mode | `OPS-058`, `OPS-059` |
| [Key manager outage](key-manager-outage.md) | Platform on-call and a key custodian | Service from the second region's replica within 15 minutes | `OPS-060`, `OPS-061` |
| [Database failover](database-failover.md) | Automatic, then platform on-call | 60 seconds | `OPS-062`, `OPS-063` |
| [Regional failover](regional-failover.md) | Incident commander | Traffic moved within 15 minutes. Stores restored within 30 minutes | `OPS-064` to `OPS-066` |
| [Approval flood](approval-flood.md) | Security operations with the rota lead | Source identified and quarantined in 10 minutes | `OPS-067`, `OPS-068` |
| [Approver compromise or lost authenticator](approver-compromise-or-lost-authenticator.md) | Platform security on-call | Pending approvals voided in 5 minutes | `OPS-069`, `OPS-070` |
| [Tool drift](tool-drift.md) | The tool's owner and a security reviewer | Triage within one working day | `OPS-071`, `OPS-072` |
| [Vulnerable component sweep](vulnerable-component-sweep.md) | Supply-chain security | Every affected backend listed and quarantined in 30 minutes | `OPS-073`, `OPS-074` |
| [Release-pipeline compromise, upstream or own](release-pipeline-compromise-upstream-or-own.md) | Release engineering and platform security | Running fleet verified against known-good digests in 1 hour | `OPS-075` to `OPS-077` |
| [Deep-path outage](deep-path-outage.md) | Platform on-call | Capacity restored or auditor swapped in 30 minutes | `OPS-078`, `OPS-079` |
| [Clock fault](clock-fault.md) | Platform on-call | Node drained in 5 minutes | `OPS-080`, `OPS-081` |

## Read this first

Two facts limit what these runbooks can do today. Each runbook repeats the
part that applies to it.

**Only `tatarusctl` is built, and no request path reads the kill list yet.**
`tatarusctl` is the only program built from this repository that talks to
the revocation authority. The decision path that would refuse a revoked
request is a library (`tatarus-pep`, which `tatarus-envoy` adapts for Envoy;
deviation D1): it checks a revocation view it is given, but no deployed
gateway runs it yet. The reference gateway in `reference/tatarusgate` keeps
a revocation table of its own and does not read the authority. The Token
Service, the Audit Ledger and the Approval Broker and Verifier exist as
libraries but do not run as services, and the Kubernetes packaging is not
built ([deviations](../kernel/deviations.md)). A `tatarusctl kill` writes a
signed, numbered entry that `tatarusctl watch` sees, but no gateway or Token
Service refuses a request because of it. The runbooks
still issue kills, because the list is the record that enforcement will read.
Until then, they stop traffic with the moves the specification allows when
the controller is missing
([When parts are missing](../spec/architecture.md#when-parts-are-missing)):
delete the workload's SPIRE registration, apply a deny network policy, or
scale the workload to zero. Where controllers the runbook does not own
would start the pods again, the tenant re-key runbook also applies a
ResourceQuota of zero pods to the namespace, a Kubernetes control that
stops every controller from creating a pod there and that deleting the
quota undoes. The specification's list does not name it.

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

The commands are written for bash with the GNU tools of a Linux host, such
as `timeout`, `date -d` and `head -c -N`. They use shell variables for values
that change per incident and per deployment. Set them in the shell you run
the runbook from:

```bash
umask 077                                          # files saved below stay readable by the tool
export AUTHORITY_DIR=/var/lib/tatarus/revocation   # the directory `tatarusctl serve --dir` uses
export CLUSTER=cluster-a                           # the cluster that authority serves
export AUTHORITY_KEY=/etc/tatarus/revocation.pub   # pinned public key of the revocation authority
export FRESHNESS_KEY=/etc/tatarus/freshness.pub    # pinned public key for freshness heartbeats
export REVOCATION_CHECKPOINT=/var/lib/tatarus/checkpoints/latest.json   # the cluster's last retained head
export OPERATOR=oncall:your-name                   # recorded as the owner of each kill
export SPIRE_NAMESPACE=spire-server                # the namespace the SPIRE server runs in
export SPIRE_POD=spire-server-0                    # one SPIRE server pod
spire() { timeout 60 kubectl exec --namespace "${SPIRE_NAMESPACE:?}" "${SPIRE_POD:?}" --container spire-server -- /opt/spire/bin/spire-server "$@"; }
export PAGED_AT=                                   # set: when the target's clock starts, in UTC, like 2026-12-10T09:58:00Z
export EVIDENCE_DIR="$HOME/incident-$(date -u +%Y%m%dT%H%M%SZ)"
if [[ ${PAGED_AT:?set PAGED_AT} =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] && [ "$(date -u -d "$PAGED_AT" +%s)" -le "$(date -u +%s)" ]; then
  mkdir "$EVIDENCE_DIR" && echo "$PAGED_AT" > "$EVIDENCE_DIR/paged-at"
else
  echo "PAGED_AT must be a UTC time like 2026-12-10T09:58:00Z, and not in the future"
fi
for id in "$CLUSTER" "$OPERATOR"; do
  [[ $id =~ ^[A-Za-z0-9._:/-]{1,256}$ ]] || echo "the revocation authority refuses: $id"
done
```

The values above are examples; use your deployment's. Give each runbook you
run its own `EVIDENCE_DIR`: set it again and create it before you start
another, even in the same shell. The `mkdir` has no `-p`, so it fails rather
than share a directory, and one runbook cannot overwrite another's records.
A target is measured from the event its Target section names, not from
when the first step ran. `PAGED_AT` holds the time of that event: the page
or alert in the paging system, a report, an advisory, or a decision, as when
the incident commander declares a region lost. Where the target starts at an
event before anyone was paged, such as the loss of a database primary or a
key's first failed renewal, `PAGED_AT` is still the page: the runbook
records the earlier time as soon as it is known, and measures from it. A
runbook sets the variables of its own incident in the step that first needs
them.

`REVOCATION_CHECKPOINT` is a copy of the head that the last incident or
drill saved and stored away from the authority's host: fetch it from that
store, not from the host itself, which a fault may have rolled back. A
cluster that has never saved a head has nothing to pin: leave
`--checkpoint` out that once, and record that the head was not pinned.
`repair-journal` cannot leave it out:
[Revocation partition](revocation-partition.md) step 7 builds the stand-in
it takes instead. The cluster, `OPERATOR`, tenants, selector values and
reason codes must be identifiers the revocation authority accepts: 1 to 256 letters, digits and the characters `._:/-`. A SPIFFE ID
passes if it is at most 256 bytes long. Check a tenant or a value you set
with the loop above before you kill with it: the authority refuses an
identifier it does not accept, and `tatarusctl kill` then prints only
`authority did not acknowledge a commit`, with the reason in the
authority's log. Join a value held in a variable to its flag with `=`, as in
`--value="$VALUE"`: an identifier may start with `-` (a tool's name can), and
clap reads such a value, standing as a word of its own, as a flag.

`spire` runs the SPIRE server's command line inside its container from this
shell, so every variable in a command expands here and the image needs no
shell. The runbooks read its `-output json`, which `entry show` takes from
SPIRE 1.6.0 on. The `pods/exec` it needs on that pod is as strong as SPIRE
admin, so grant it for the incident rather than as a standing right, and
make that grant quick to take: a runbook that needs it asks for it at the
page, and isolating a node never waits for it. Change `spire` to match how
your SPIRE server runs:

- Its admin socket is not the default, `/tmp/spire-server/private/api.sock`:
  add `-socketPath` and the socket's path after `"$@"`. A flag belongs to
  the subcommand, so it comes after it, and the `entry show` and `entry
  delete` the runbooks run take only flags.
- It runs in a cluster other than your current kubeconfig context: add
  `--context` and that context's name to the `kubectl exec`.
- It runs outside Kubernetes: run it on its host instead, quoting each word
  for the remote shell, as in
  `spire() { timeout 60 ssh spire-host -- "$(printf '%q ' /opt/spire/bin/spire-server "$@")"; }`.

`timeout 60` ends a call that hangs, such as one to a SPIRE server that no
longer answers, and the call then fails like any other: a runbook that goes
on when a listing fails also goes on when it hangs.

`tatarusctl` reads keys, checkpoints, receipt spools and watcher
configurations only from regular files, not symbolic links, that are owned
by the account running it, root included, and that group and others cannot
write. A public key is the raw 32 bytes. That is why the shell above sets
`umask 077`, why the runbooks copy a spool with `install -m 0600` before
verifying it, and why anything mounted from a Kubernetes Secret or ConfigMap
(a symbolic link into its data directory) must be copied to such a file
first. Run every command of a runbook as one account.

`tatarusctl kill`, `revocation-checkpoint` and `watch --dir` talk to the
authority over its private Unix sockets in `$AUTHORITY_DIR`, so they run on
the authority's host, as the account that runs `tatarusctl serve` and owns
that directory ([Phase 0](../phase-0.md)); `repair-journal` and `serve` must
run as that account too. Root can reach the sockets, but it is not exempt
from the ownership rule above: as root, pass copies of the public keys and
the checkpoint made with `install -m 0600`. `watch --network-config` runs
away from the authority's host, but only where three things hold: a watcher
configuration, an SVID bound to the pod it runs in whose SPIFFE ID is in the
authority's signed reader policy, and keys and configuration that are files
as above ([Phase 0](../phase-0.md)). Every kill names one tenant: a kill that
must cover several tenants is issued once per tenant. Once started, `watch`
runs until it is stopped, so the runbooks bound it with `timeout` and read
the last line it wrote. A `watch` that exits with any status but 124, the
status `timeout` gives, failed to start and wrote no last line: read its
error output.

So a runbook can run on two machines: `kubectl` and `spire` where you reach
the cluster, and the commands above on the authority's host. On the second
machine, set `EVIDENCE_DIR` to a directory of the same name, create it, and
copy `paged-at` there and any file a later step reads there. Set the
variables a step uses in the shell that runs it. A value that a second
person checks is checked in the shell that will use it, just before the
command that uses it, so a value typed again on the other machine cannot
miss the check.

## Checking the runbooks

```bash
python3 tools/ci/check_runbooks.py
```

It fails when a runbook drifts from the specification's table, lacks a
section, has a step that is neither a command nor marked, or names a
`tatarusctl` subcommand, flag or selector kind the tool does not have, or a
literal identifier the revocation authority would refuse, in a runbook or in
this index. It reads a `tatarusctl` command after
`&&`, `;`, `|` or a keyword such as `do`, or behind `timeout`, `sudo` or
`env`, and fails on a `tatarusctl` it cannot read: inside `$(...)` or
backticks, in a subshell, a function or a here-document, behind `ssh`,
`xargs` or `bash -c`, or in a block that is not a bash block. It also fails
when the tool's source uses a clap setting it does not model, so that a
constraint added to the tool cannot pass unseen. It does not run anything: a
value held in a variable, and a rule the tool checks only after parsing, are
left to the run, except the one choice `policy rollback` needs (`--current`
or `--no-current`). Verified CI runs the same check through
`python3 -m unittest discover -s tools/ci/tests`.

## Security considerations

- **A kill is not undone by these runbooks.** No `tatarusctl` command lifts a
  kill; the specification's two-person lift is not built. Check the selector
  (tenant, kind, value) before you run one: when enforcement reads the list, a
  kill on the wrong selector will stop the wrong traffic until two people lift
  it. For the same reason, a runbook whose action must be undone later, such
  as quarantining a backend until it is patched, does not use a kill.
- **Preserve evidence before you remove anything.** The node-compromise
  runbook isolates the node rather than deleting it, copies its receipt
  spool and verifies the copy against the node's enrolled key before the
  pod is removed. When isolation cannot be shown to hold, containment comes
  first: the runbook takes a short capture, removes the pod, and records
  what was lost with it. Every
  runbook that kills keeps each signed kill record and then the verified
  revocation head in `$EVIDENCE_DIR`. A deleted pod cannot be examined:
  deleting it destroys its containers' writable layers, its `emptyDir`
  volumes and the logs its node keeps for it, so copy what a runbook names
  before the step that deletes it. A memory checkpoint of a container holds
  whatever secrets were in its memory: if one is taken, it goes to the
  platform's restricted forensic store, never into `$EVIDENCE_DIR`.
- **A registrar can undo an isolation.** Deleting a pod's SPIRE entries holds
  only while nothing registers the pod again. A registrar that creates
  entries from pod labels, such as spire-controller-manager, recreates them
  on its next pass if one of its selectors still matches the isolated pod.
  The node-compromise runbook leaves that pod only the label
  `tatarusgate.io/isolated=true`, and checks that its entries stay deleted.
  The Kubernetes packaging is not built yet; when it is, every
  `ClusterSPIFFEID` it ships must exclude that label from its pod selector
  (`matchExpressions: [{key: tatarusgate.io/isolated, operator:
  DoesNotExist}]`), so a registrar cannot reissue the node's identity.
- **The kill list is finite.** An authority's journal holds at most 10,000
  entries, and none is ever reclaimed; when it is full, every later kill is
  refused. Re-running a kill on the same selector uses no new entry: the
  authority returns the record it already holds. Before a kill loop, count
  its distinct selectors against what is left: `revocation-checkpoint`
  prints the head, and 10,000 less its `sequence` is what remains.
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
