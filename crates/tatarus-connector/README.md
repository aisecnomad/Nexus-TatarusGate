# Pilot record backend

The `tatarus-connector backend` process owns the records, their commit journal and the Unix socket. Only the authenticated connector should be able to use that socket. Keep the backend credential and storage inaccessible to the proxy and the agent.

## Start and recover

Use a persistent local filesystem that supports exclusive file locks, atomic rename and directory sync. The service user needs a private, trusted parent directory for storage. Keep the socket outside the state directory. The credential file must be readable by its owner alone.

Provision the socket directory under a trusted parent, owned by the backend UID. Use mode `0700` for a single UID. With separate backend and connector UIDs, give their dedicated socket group search permission on the directory (for example `0710`), and pass that GID to `--socket-group`. The backend checks directory ownership and refuses a symlink or group- or other-writable socket directory at startup. Keep the socket mount, credential copies and backend state out of the proxy and agent containers. [Release 1a isolation evidence](../../docs/release-contract.md#rc-1-there-is-no-way-round)

For the first start, provide an existing JSON array of records as the seed. A record looks like `{"id":"inv-1","body":"Invoice one","notes":[]}`. The state directory must be new.

For container deployments, run these commands as the backend user before
starting the listener.

```sh
tatarus-connector backend-init --state-dir /var/lib/tatarus/records --seed /etc/tatarus/records.json
tatarus-connector backend-init --state-dir /var/lib/tatarus/records
```

The first command creates a private snapshot once, closes it and verifies that
it reopens. It refuses an existing directory. The compatibility command
`init-store` performs the same bootstrap and always requires `--seed`.
Neither command needs a backend credential.

The second command verifies the existing store, including its exclusive lock,
ownership and checksum. Run this check in an initialization container before
the backend starts. It refuses missing, corrupt, partial or active storage.
If verification fails, stop and reconcile against a trusted recovery point.
Never retry with a seed or schedule bootstrap on restart. Reseeding after
volume loss would discard spent approvals.

Keep the seed out of the running workload. Start the provisioned backend with

```sh
tatarus-connector backend \
  --socket /run/tatarus/records.sock \
  --credential /run/secrets/records-credential \
  --state-dir /var/lib/tatarus/records
```

On every restart, omit `--seed` and use the same `--state-dir`. The backend refuses to reseed an existing directory, start without its snapshot, or share an active store with another writer. For separate connector and backend users, also specify `--connector-uid` and `--socket-group` as described by `backend --help`.

A snapshot holds the records, note identifiers, retractions and consumed authorizations together. The service synchronizes the staged snapshot, rechecks expiry, publishes it atomically and synchronizes its directory before acknowledging a write. If that last step fails, stop the backend and reopen its store before reconciling. The checksum detects corruption. Protect the volume against unauthorized edits, rollback and disclosure, including in backups. Restoring an older snapshot can re-enable a spent approval or [a spent read credential](#a-credential-is-used-once).

This single-writer pilot rewrites the whole snapshot on a change and caps it at 16 MiB. It refuses updates beyond that bound and never evicts a consumed approval. Independent replicas require a shared transactional authority for the records and both uniqueness checks. The library's `MemoryBackend::new` is ephemeral and intended for tests.

## A credential is used once

The connector refuses a credential it has used, and keeps that list in memory. The lasting record is the backend's. The connector sends the operation of each credential with its call. The store writes the operation to the arrival ledger, `arrivals.v1.jsonl` in the state directory, before it hands out a record, and loads the ledger at start. A read credential that returned a record is therefore refused after a connector restart, after a backend restart, and by a second connector on the same store. A write the store refused as full, stale or expired is not made later with the same credential. Repeating a committed write returns its commit. A call for a record that does not exist is not listed, because no record is added to a store after it is made.

A read spends its credential when it is sent to the backend, even if the answer is lost or unreadable. The connector accepts the same credential again only if nothing was sent, or if the backend refused the connector's own credential. Otherwise ask the gateway for a new call.

Keep the ledger with the snapshot. Deleting it, restoring an older volume, or starting a second store with the same records allows a read credential again until it expires, about a minute after it was issued. A full ledger stops attributed reads and writes. `tatarus-connector export-arrivals` verifies and exports it; entries of kind `refused` are writes the store refused. A backend from before that kind does not open a ledger that holds one, so after the first such line it cannot be rolled back on the same state directory.

An embedding that implements `BackendPort` itself must refuse a second call for an operation in the same way.

## Pin the connector's decision versions

Pass `--decision-versions /etc/tatarus/versions.json` to `tatarus-connector serve` alongside its identity, trust and backend arguments. Supply the independently deployed Registry version and the exact set of applicable policy versions, including the platform floor. For example, a deployment with Registry 3, platform 4 and finance 1 uses this file.

```json
{"registry_version":3,"policy_bundle_versions":{"platform":4,"finance":1}}
```

The signed operation must match every version. A missing or additional bundle also fails verification. Reload these pins with the trust files using `SIGHUP`. Use `--backend-socket /run/tatarus/records.sock` for the deployment above, along with the connector's private copy of the credential under `--backend-credential`. Specify `--backend-uid` when the backend runs as a different user.

With `--token-service-address`, startup requires a verified key fetch.
On `SIGHUP` the connector applies the locally verified roots, entry catalog,
gateway set and decision versions before contacting the Token Service.
It retains only current signing certificates that pass verification under
the new roots and requests an immediate refresh. If no keys survive, the
connector refuses credentials until a verified refresh succeeds. An
unreachable Token Service cannot delay gateway removal. Invalid local
policy files leave the last verified generation in place. Without live key
refresh, deploy `--working-certificates` with the other trust files.

## Enable one approved annotation

The deployed connector serves reads only unless `serve` receives `--annotation-task DIR`. Supply the same task to the gateway. The chart passes it to neither, so the write does not complete there ([known limit QL-19](../../docs/kernel/known-limits.md#release-artifacts-and-qualification)). The trusted directory contains `task.dsse` and three independently pinned public keys named `workflow.der`, `entitlement.der` and `sender.der`. See [task enrollment](../../docs/how-to/qualify-the-read-pilot.md#enroll-the-optional-annotation-task). The connector loads the task at startup. A trust reload does not replace or renew it.

The task adds a restriction to the signed operation, approval and preview checks. The connector checks the record tenant, tool pin, subject, tree, actor, pod, gateway certificate, audience and request digest. It sends the earlier of the task and credential deadlines to the resource. A task alone cannot authorize a write. The [approval setup](../../docs/how-to/run-the-token-service.md#pilot-exchanges) requires a trusted host.

An embedding using `Connector::new` always enforces the signed operation and the approved precondition for writes. Call `.with_annotation_task(None)` for read-only operation or `.with_annotation_task(Some(grant))` to require the additional exact annotation task.

## Approval and recovery contract

The approved preview is SHA-256 over the RFC 8785 canonical JSON of the complete record returned by `get_record`. Use `Record::preview_digest` to compute it. The connector verifies the signed operation and forwards its operation ID, approval digest, approved preview digest, request digest and deadline over the authenticated socket. The backend trusts the credentialed connector to authenticate those fields. It checks its own record version and clock under the write lock.

A write spends its operation ID and approval digest independently. An exact replay resolves to the original note, even after a retraction. Reusing either identifier for a different write fails. The caller's per-record idempotency key is a third constraint.

After an ambiguous reply the connector checks `GET /commits/{operation}` through the same authenticated socket. Only a matching record, note, key and authorization prove that exact write committed. A missing commit can still be in flight. Treat `outcome_unknown` as unresolved and look up the operation again before considering another attempt. Do not use a fresh operation ID or approval as a retry.
