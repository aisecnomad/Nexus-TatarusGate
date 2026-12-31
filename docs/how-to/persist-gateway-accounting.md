# Persist gateway accounting across a restart

The standalone processor requires `--accounting-dir` when it runs with
`--security-adapters`. On Unix, this directory retains the Engine's budget
usage, behavior history, open operations and finalized-operation replay
tombstones. An allowance is not returned until its updated accounting is
durable. A storage failure withholds that decision and fences subsequent
Engine calls until the process is recovered.

This is local, single-instance persistence. It does not enable gateway high
availability, replicate the Token Service, or supply a shared transactional
counter. Embedded deployments and the explicit `--evaluation-adapters` mode
may still use in-memory accounting; an embedded host opts in with
`Deployment::with_local_accounting` before it serves calls.

## Provision the directory

Stop the processor and provision a dedicated directory on persistent storage.
It must be owned by the processor's effective UID with mode `0700`. Every
ancestor must be a real directory owned by root or the processor's effective
UID, with no group or other write permissions. A root-owned sticky directory,
such as `/tmp`, is permitted when its next component is also owned by root or
the processor. Symlink components and `..` traversal are refused. Relative
input is resolved to a stable absolute path once at startup. These checks run
at startup and around each accounting commit; making an ancestor writable
later fences the Engine until recovery. The filesystem must support exclusive
file locks, atomic replacement, file sync and directory sync. Retain the same
directory across process and Pod
replacement. An ephemeral directory does not provide restart recovery.

The processor creates `accounting.lock` and `accounting.json` as private,
single-link regular files. File opens, cleanup and snapshot replacement use
the held directory descriptor, so writes and directory sync address the same
directory inode even if its pathname changes. Directory, lock and snapshot
replacement is checked before a decision leaves the Engine. The lock is held
for the process's lifetime and is separate from the snapshot file that is
atomically replaced. Do not delete or replace either file to make another
process start. Keep one
processor instance; distinct volumes would give replicas independent limits.

The snapshot is bounded to 64 MiB. Its checksum detects corruption. It does
not protect against a privileged administrator restoring an older valid
snapshot or deleting the whole directory. Backups, access controls and an
independent recovery procedure remain necessary. No rollback guarantee or
distributed fencing is provided by this journal.

## Initialize once with the complete serving configuration

Use the exact complete `serve` command intended for this processor, including
its signed state, identity files, WAL and Token Service settings, adapter
configuration and other engine configuration. Add these flags for its first
launch only:

```text
--accounting-dir /var/lib/tatarusgate/accounting --initialize-accounting
```

For example, if `serve_args` is a Bash array containing all of those existing
arguments, the first launch is:

```bash
tatarus-extproc-server serve "${serve_args[@]}" \
  --accounting-dir /var/lib/tatarusgate/accounting \
  --initialize-accounting
```

This starts the real processor after initializing its accounting. It is not
an offline command that seeds a default Engine. Preserve the deployment's
ordinary network controls and admission checks during this launch.

After a successful initialization, remove `--initialize-accounting` from the
deployment configuration. Every subsequent launch uses the same full
configuration and directory:

```bash
tatarus-extproc-server serve "${serve_args[@]}" \
  --accounting-dir /var/lib/tatarusgate/accounting
```

Initialization refuses an existing marker, including one left by an
interrupted initialization. A later startup failure can also leave a valid
initialized journal; retry that journal without the initialization flag.
An established marker with missing or corrupt state requires recovery, not
another initialization. The process never silently falls back to empty
counters.

## Recover conservatively

Fence the old process before restoring a backup or promoting a replacement.
Preserve the original files and recover the directory as one consistent
state. Normal startup verifies the checksum, file ownership, permissions,
snapshot structure and accounting totals before it accepts that state.
Missing state, conflicting writers, changed limits or inconsistent data
refuse startup. Replacing a live process's lock or snapshot also fences that
process's next accounting operation.

An unresolved operation and its reservation remain charged after restart.
Do not infer that a backend did nothing because its caller disappeared.
The standalone CLI adds no command that automatically resolves these
operations from the WAL. An embedded host must reconcile authoritative
outcomes before using the existing tenant-scoped operation closure API.
Preserve the evidence needed for that reconciliation.

Persistence runs synchronously under the Engine's accounting lock. A stalled
filesystem can block admission; there is no filesystem deadline or guarantee
that an HTTP timeout cancels a sync already in progress. Monitor storage
health, capacity, latency and dependency refusals. If persistence fails, stop
and recover the process instead of attempting to resume calls on its fenced
in-memory state.

## Limits and migration

Recovery requires the same configured default budget, identity overrides,
baseline behavior profile and monitor bounds. It preserves history when
signed route settings change, but does not invent a migration for changed
accounting limits or a new snapshot version. Changing a default or a profile
requires a reviewed migration that retains outstanding usage and operations.
No automatic migration or reset procedure is supplied. Preserve the original
reader, files and evidence until a proposed migration has been verified.

The older library-only `TaskGrantTracker` is refused with durable accounting;
its grants cannot silently regain their allowance after recovery. The current
gateway's signed task grants continue to require their separately configured
durable cumulative counter. Route admission rates, discovery state, MCP
session keys and the Token Service's own state are outside this snapshot.

Run the local recovery checks with:

```bash
cargo test --locked -p tatarus-engine --test shared_engine
cargo test --locked -p tatarus-extproc-server --test service_binary accounting
```

These checks exercise restart, abrupt process exit, unresolved reservations,
concurrent admissions, corrupt state, unsafe directory ancestors, directory
and file replacement, writer fencing and failed writes. They
do not qualify a production filesystem, latency budget or multi-host failover.
