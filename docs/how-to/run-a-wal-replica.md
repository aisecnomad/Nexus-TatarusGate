# How to run a Receipt WAL replica

`tatarus-wald` is one replica of the Receipt WAL as a process (`RMP-035`,
ADR 0010). It serves the replica endpoints of `tatarus-wal` over mutual TLS 1.3
with SPIFFE identities, stores a statement only when its writer is granted that
kind of statement, and acknowledges it once it is on disk. A deployment runs
three, and a writer needs two acknowledgements.

This page takes you from the files a replica needs to three running processes
and says what to look at when one refuses to start.

It is evaluation grade. The replica has not run under load, its write deadline
is not measured on real storage, and its log is not encrypted at rest. Read
[the known limits](../kernel/known-limits.md#tatarus-wald) (`WD1` to `WD12`)
and those of [the library](../kernel/known-limits.md#tatarus-wal) before you
give it a record that matters.

## What decides who may write

A platform administrator signs one **access document** for the log of one
deployment. It names the replicas that hold the log, which workload may write
which kind of statement, which workload may record a person's decision on an
unknown outcome, and which may read.

A replica applies the grants of that document and no others. Its configuration
file names where the document is and has no member that names a grantee: a
configuration with a `writers` member is refused. A grant therefore cannot
enter by a mistake in a configuration file, and a change to the grants is a
signed document that is reviewed as one.

The configuration is still trusted. It chooses the trust roots the document is
verified against (`trust_roots_sha256`), the deployment the replica holds and
the directory that remembers the highest version accepted. Whoever can write
the file can point the replica at roots of their own making and a document
signed under them, or at an empty `state_dir` and an older document
([WD9](../kernel/known-limits.md#tatarus-wald)). Give the configuration the
protection you give the trust roots: the process refuses one that another
account can write, and it cannot check who wrote it.

The replica refuses a document that:

| Check | Why |
| --- | --- |
| Is not signed by a person the pinned trust roots list as a platform administrator | Another role's signature, or a key the roots do not hold, grants nothing. |
| Has an empty validity window, starts in the future, or has expired | Only grants valid at the time of acceptance can advance the stored version. |
| Is for another `deployment` | A document signed for one log is not authority over another. |
| Does not name this replica's own SPIFFE ID among `replicas` | The same. The ID comes from the replica's certificate and is not configured in PEM mode. |
| Names a workload outside the trust domain of the pinned roots | Such a workload could never present a certificate the replica accepts, so the entry is an error. |
| Makes a replica a writer or a resolver, or a resolver a writer | A replica admits statements and does not make them. A resolver records a person's decision and nothing else. |
| Lists a workload twice, a kind twice in one grant, or a writer with no kind | Two entries for one workload are two places to read what it may do. |
| Has a member the replica does not know, or is not canonical JSON | A member a replica ignores is a grant an administrator believes is in force. |
| Has a version lower than one this replica accepted, or the same version with other content | An administrator withdraws a grant by signing a higher version. The older document, which is still validly signed, must not be put back. |

## Prerequisites

| File | What it is | Where it comes from |
| --- | --- | --- |
| Trust roots | The root public keys and the signers, canonical JSON, pinned by its SHA-256 digest | The key ceremony ([key-ceremony.md](../key-ceremony.md)) |
| Access document | The signed grants, one DSSE envelope in canonical JSON | `tatarus_wal::sign_access_document`, signed with a platform administrator's key |
| A workload identity | A SPIRE Workload API socket, or PEM files that a sidecar rotates | Your SPIRE deployment |
| `log_dir` | The directory of the log's segments. The replica creates it. | A local disk, one per replica |
| `state_dir` | The directory of the version state. It must exist. | The same volume as `log_dir`, a different directory |

The process checks who can change what it trusts before it reads it.

| What | What the process requires |
| --- | --- |
| The configuration, the trust roots and the access document | A regular file owned by the account that runs the process and not writable by group or others |
| `state_dir`, the version state file and its lock file | Each owned by that account and not writable by group or others. The record of the highest version accepted is unsigned: whoever can replace it can have an old document accepted again. |
| `log_dir` | Private to that account (`0700`). The replica sets this when it creates the directory. |
| PEM identity files, when you use them | Owned by that account or by root and not writable by group or others, the private key readable by its owner alone |

`log_dir` is checked for its mode and not for its owner.

On Kubernetes:

- Do not set `fsGroup` on the volume of `state_dir`. Run an init container
  that sets its owner to the account and its mode to `0700`.
- A ConfigMap or Secret volume does not work for the configuration, the trust
  roots or the access document. Kubernetes mounts each of them as a symbolic
  link to a file that root owns, and the process follows no link and requires
  its own account as the owner. Copy the three files in an init container to
  an `emptyDir` that the replica's account owns, with mode `0600`, and point
  the configuration there. PEM identity files may be links
  ([WD11](../kernel/known-limits.md#tatarus-wald) says what is not checked
  about them).

## Build

```bash
cargo build --release --locked -p tatarus-wald
```

The binary is `target/release/tatarus-wald`.

## Write the access document

The example shows all required members. A list may be empty except
`replicas`. Optional `not_before` and `not_after` are UTC milliseconds since
the Unix epoch. The start is inclusive and the end exclusive. When both
are present, the start must precede the end.

```json
{
  "version": 7,
  "deployment": "cluster-a",
  "replicas": [
    "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/wal-0",
    "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/wal-1",
    "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/wal-2"
  ],
  "writers": [
    { "workload": "spiffe://prod.tatarus.internal/ns/gateway/sa/engine",
      "kinds": ["dispatch_intent", "dispatch_outcome"] },
    { "workload": "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/token-service",
      "kinds": ["mint_record", "approval_use"] },
    { "workload": "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/revocation",
      "kinds": ["revocation_accepted"] }
  ],
  "resolvers": [
    "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/resolver"
  ],
  "readers": [
    "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/auditor"
  ]
}
```

`tatarus_wal::sign_access_document(version, deployment, &replicas, &access,
&[&admin_key])` writes the payload in canonical form, signs it under the
payload type `application/vnd.tatarusgate.wal-access.v1+json` and returns the
bytes of the file. There is no command that signs one
([WD4](../kernel/known-limits.md#tatarus-wald)): the administrator's key
belongs in the key manager the ceremony chooses, and a command that read it
from a file would be the custody decision made by accident.

List a workload under `readers` only when it audits the log or reads it for
the Token Service. A reader sees every record and shares the replica with the
writers. A replica keeps at most four pages that one reader has asked for and
not taken, over all its connections. It refuses the next read with
`overloaded` (HTTP 429) until the reader takes one or gives it up. Writes,
health requests and the other readers go on.

Give every replica of the deployment the same file. `deployment` is a name you
choose for the log: 1 to 128 bytes of letters, digits and `. _ : / -`. A name
outside that is reported as `version was refused`, because the name is the key
the version is remembered under.

The helper above omits both bounds. To set them, include them in the
canonical payload before signing. Without `not_after` the grants have no
automatic expiry. A running replica refuses new reads, writes and health
requests outside the signed interval. The administrator's own entry in the
trust roots is checked on verification at startup and reload. Its expiry
alone does not revoke grants already loaded
([WD12](../kernel/known-limits.md#tatarus-wald)). Schedule rotation before
either deadline.

## Write the configuration

One JSON file per replica. A member the process does not know is an error.

```json
{
  "bind": "0.0.0.0:7000",
  "deployment": "cluster-a",
  "identity": {
    "workload_api_socket": "/run/spire/agent.sock",
    "spiffe_id": "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/wal-0",
    "spire_agent_uid": 4242
  },
  "trust_roots": "/etc/tatarus/trust-roots.json",
  "trust_roots_sha256": "<64 lowercase hex characters>",
  "access": "/etc/tatarus/wal-access.json",
  "log_dir": "/var/lib/tatarus/wal/log",
  "state_dir": "/var/lib/tatarus/wal/state"
}
```

| Member | What it decides |
| --- | --- |
| `trust_roots_sha256` | The roots are accepted only if they hash to this value. Pin it from the ceremony record, not from the file on disk. |
| `deployment` | Which log this replica holds. The access document must carry the same name. |
| `identity` | Either the Workload API socket with the SPIFFE ID expected of this replica and `spire_agent_uid`, the account the agent must run as, or PEM files named `certificate_chain`, `private_key` and `trust_bundle`. `spire_agent_uid` is required with the socket. |
| `access` | Where the signed access document is. The file decides the grants. This member only finds it. |
| `state_dir` | Where the highest access document version this replica accepted is kept. Keep it on the replica's persistent volume: a replica that starts with an empty `state_dir` accepts any validly signed version ([WD5](../kernel/known-limits.md#tatarus-wald)). |
| `require_pod_uid` | Optional, `true` when left out: a caller whose certificate names no pod instance is turned away in the TLS handshake. Set it to `false` only where the writers' certificates name none. |
| `test_environment_evaluation_custody` | Defaults to `false`. Select `true` only for the [isolated annotation rehearsal](qualify-test-environment-1a.md) with evaluation roots and dedicated replica storage. The replica refuses high-impact records signed for the other profile. |

A caller must hold a certificate in the trust domain of the pinned roots.

## Check the files without the network

```bash
tatarus-wald check-config --config /etc/tatarus/wald.json
```

Expected output on success:

```text
ok: replica spiffe://prod.tatarus.internal/ns/tatarus-system/sa/wal-0, access document version 7 sha256:<digest of the signed payload>
```

The command verifies the trust roots against the pinned digest and the access
document against the roots, checks the signed validity window, deployment
and replica, and checks the version against `state_dir`. In PEM mode it
checks the certificate's validity window just as `serve` does. In Workload API
mode it checks the configured SPIFFE ID without contacting the agent. It opens
no socket and no log, writes nothing and takes no lock, so it is safe to run
beside a serving replica and to run on a candidate document before you deploy
it. Compare the digest it prints across the three replicas: they must be the
same.

## Run

```bash
tatarus-wald serve --config /etc/tatarus/wald.json
```

A start runs in this order, and stops at the first step that fails:

1. Read the configuration, the pinned trust roots and the access document, and
   verify the document.
2. Obtain the workload identity.
3. Check that the document is for this deployment and this replica and is not
   older than one accepted before. Nothing has been written up to here.
4. Take the lock on `state_dir`, open the log and read all of it, and bind the
   address.
5. Recheck the validity window. Record the document's version as the lowest
   this replica accepts from now on, and serve.

A start that fails at step 4, on an address in use for example, has recorded
nothing, so the document it carried is not yet the floor. `SIGTERM` or
`SIGINT` during a start ends it, once a read of the log that has begun is
complete.

The replica logs one line per event on standard error. When it is ready:

```text
ts=1795478400.123 level=INFO target="tatarus_wald" message="receipt WAL replica listening" addr="0.0.0.0:7000" replica="spiffe://…/sa/wal-0" access_version=7 records=1042
```

`SIGTERM` or `SIGINT` stops it. It stops accepting connections, lets a request
in flight finish for up to six seconds, and logs `receipt WAL replica stopped`.
A record it acknowledged is on disk before the acknowledgement was sent, so a
replica that is killed keeps it too.

A caller the replica turns away leaves no line in this log
([WD10](../kernel/known-limits.md#tatarus-wald)). The log shows starts, stops,
and a statement that contradicts one already stored. It does not show a
workload that tried to write a kind it is not granted.

## Change the grants

Plan a maintenance window. Each multi-replica gateway pins one version and
SHA-256 digest at startup. Gateway `SIGHUP` leaves those arguments unchanged.
When two of three replicas switch documents, the old gateway can no longer
count two matching acknowledgements and fails closed with
`record_unavailable` (503). An unsuccessful append may still have reached
disk. A writer without this pin can accept mixed acknowledgements
([WD2](../kernel/known-limits.md#tatarus-wald)).

1. Sign a higher version for the same deployment and replica membership.
   Stage the file separately. Run `tatarus-wald check-config` on each replica
   with a candidate configuration pointing at it and the existing `state_dir`.
   Check the version and signed **payload** digest against the reviewed
   document on all three hosts. A future start time blocks this check.
2. Close ingress, drain in-flight operations, reconcile outstanding records
   and stop all gateways and other writers, including the Token Service.
   Keep automatic restarts and background retries paused. Preserve every
   replica's log and version state. If access must be withdrawn immediately,
   isolate replicas still applying the old grants before proceeding.
3. Atomically replace the access file on each replica and send the replica
   `SIGHUP`. Confirm `access document reloaded` and the expected
   `access_version`. Where an init container copies inputs, restart the
   replica with the new source and retained storage. Verify
   `access_version` and `access_digest` through authenticated `/v1/wal/health`
   on every replica. A refused reload retains the previous grants subject
   to their original expiry.
4. Start all gateways with the new `--wal-access-version` and
   `--wal-access-sha256` (64 lowercase hex digits, without the `sha256:`
   prefix). The chart takes them as `walAccess.version` and
   `walAccess.sha256`. Check the rendered arguments and ensure no gateway
   with the prior pin is serving. Update other writers and readers from the
   same reviewed grants. Verify quorum with a fresh operation before opening
   ingress.

If any check fails, keep traffic paused. Repair the rollout using the
reviewed document or sign a higher version if its contents need to change.
Never clear the version state or relax a gateway pin. Reconcile uncertain
operations against the original records before retrying. Do not reissue
them under a new grant merely to make a quorum.

## When it refuses to start

The process names the step that failed on standard error and exits with a
non-zero status. The log is not opened unless the document is one the replica
may run on, and the document's version is recorded only by a replica that got
as far as listening.

| It says | What to check |
| --- | --- |
| `parse the configuration` | A misspelt or unknown member. The configuration cannot name writers or readers. |
| `load the pinned trust roots` | The file does not hash to `trust_roots_sha256`. Do not update the pin from the file: find out which is wrong. |
| `open the configuration`, `open the trust roots`, `open the access document` | The file is missing, is a symbolic link, is not owned by the process's account, or is writable by group or others. |
| `spire_agent_uid is required` | The identity names a Workload API socket and not the account the agent runs as. |
| `fetch the workload identity from the Workload API` | The agent did not answer in ten seconds, runs as another account than `spire_agent_uid`, or issued another SPIFFE ID than `spiffe_id`. |
| `load the workload identity files` | A PEM file is missing or writable by group or others, the private key is readable by more than its owner, or the leaf certificate has expired or is not yet valid. |
| `log_dir and state_dir must be different directories` | Check whether both paths resolve to the same directory, including through a mount or a parent directory link. |
| `not a signed envelope in canonical JSON` | The file was reformatted, or holds more than the envelope. Use the bytes the signing step produced. |
| `signature or payload is invalid` | Not signed by a platform administrator of the pinned roots, signed under another payload type, the signer's entry has expired, or the payload has an unknown member. |
| `not yet valid`, `has expired`, `validity interval is empty` | Check the replica clock and the signed time bounds. An invalid document cannot advance the recorded version. |
| `for another deployment` | `deployment` in the configuration and in the document differ. |
| `does not name this replica` | The replica's SPIFFE ID is not in `replicas`. |
| `version was refused` | The document is older than one this replica accepted, or has that version with other content. Deploy the newest signed document. If the newer one was a mistake, sign a still higher version: there is no way back to an older one. A `deployment` name the version state cannot hold says this too. |
| `read the durable version state` | The version state file exists and is not one this process wrote: it belongs to another account, is writable by group or others, or does not parse. |
| `open the durable version state` | `state_dir` is missing, belongs to another account, is writable by group or others, or another replica process holds it. |
| `open the log` | `log_dir` exists and is not private (`0700`), is held by another process, or an entry that passed its checksum cannot be read. A replica that cannot read its own log does not start: its peers hold the records, and a person decides how to restore this one. |
| `bind the replica endpoint` | The address in `bind` is in use or is not one of this host. |
| `terminated before the replica was listening` | A signal arrived during the start. |

## Verify it

```bash
cargo test --locked -p tatarus-wald
cargo test --locked -p tatarus-wal access_document
```

The process tests run replicas on loopback, exercise quorum through stops
and restarts, and check the grants for readers and writers. They also test
refused time windows at check, start and `SIGHUP`, and demonstrate the
quorum handover between two separately pinned clients. The library tests
cover the exact interval boundaries and document verification.
