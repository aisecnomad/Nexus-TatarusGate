# How to run the egress authority

`tatarus-engined` is the Engine's side of the boundary sidecar's egress
question, as a process. The sidecar (`tatarus-sidecar serve`) lets a
destination through its compiled allowlist and then asks the Engine over a
Unix socket, `POST /v1/egress/authorize`, whether this egress may proceed.
Nothing served that endpoint before this binary. It answers from three
things it holds locally: a destination table, a signed state document that
says which delegation tree each agent uid serves and what the tree's taint,
kill and revocation freshness are, and the freshness ladder the gateway
shares (`tatarus-revocation`). The decision itself is
`tatarus_engine::egress`; this page is about running the process beside the
sidecar.

It is a pilot-grade piece. Read [the limits](#limits) before you give it a
task that matters.

## Where it sits

`deploy/sidecar/pod-with-sidecar.yaml` puts three containers in one Pod: the
sidecar as uid 20002, the agent as uid 20001, and the Engine. The sidecar's
configuration names `engine_socket` (`/run/tatarus-engine/engine.sock`) and
`engine_uid` (20002): before it writes a question it checks, from the
kernel's record of the peer, that the process on the socket runs as that
uid. `tatarus-engined` therefore runs as uid 20002 in the `engine`
container, with the `engine` volume mounted at `/run/tatarus-engine`, and
admits on its socket only a peer running as `sidecar_uid`, also by the
kernel's record. Neither side trusts the path: a path is only a name.

The agent container mounts neither the socket nor either configuration.

The state document is in a second volume, `state`, mounted at
`/run/tatarus-state`. The Engine mounts it read-only and the sidecar does not
mount it. The sidecar runs as the Engine's own uid, so a volume that both of
them could write would let a compromised sidecar put an older, validly signed
document back in the file. Only the writer should mount `state` read-write,
as a container under another uid. The sample Pod has no writer, so as it stands
nothing can create the first document, and the Engine refuses to start until
one exists. The sidecar mounts `engine` read-only: connecting to a socket does
not need more.

## Build

```bash
cargo build --release --locked -p tatarus-engined
```

The binary is `target/release/tatarus-engined`.

## Write the configuration

One JSON file. A member the process does not know is an error, and so is a
duplicate member, so a misspelt setting cannot be ignored.

```json
{
  "socket": { "path": "/run/tatarus-engine/engine.sock", "mode": "owner_only" },
  "sidecar_uid": 20002,
  "destinations": [
    { "suffix": "records.internal", "port": 443, "class": "internal_record" },
    { "suffix": "api.example.com", "port": 443, "class": "external_sink" },
    { "suffix": "example.com", "port": 443, "class": "blocked" }
  ],
  "state": {
    "path": "/run/tatarus-state/state.json",
    "verify_key": "<64 lowercase hex characters: the Ed25519 public key that signs the document>",
    "refresh_ms": 1000,
    "max_future_skew_ms": 500
  },
  "limits": { "max_connections": 256, "request_timeout_ms": 2000, "shutdown_grace_ms": 5000 },
  "log_level": "info"
}
```

| Member | Meaning |
| --- | --- |
| `socket.path` | Where the socket is created. The directory must exist and be writable by this process, and by nobody who is not trusted to replace the socket. A socket already there is replaced only if nothing answers on it. |
| `socket.mode` | `owner_only` (0600, the default) or `owner_and_group` (0660). The peer check applies on top of the file mode. |
| `sidecar_uid`, `sidecar_gid` | The uid the sidecar runs as: the only peer admitted. A connection from any other uid is closed before a byte is read. `sidecar_gid` restricts the group as well. |
| `destinations` | The table. `suffix` is a lowercase DNS name that matches a host equal to it or ending in `.` plus it, so `example.com` matches `api.example.com` and not `evilexample.com`. `port` is one port. `class` is `internal_record`, `external_sink` or `blocked`. The most specific (longest) matching suffix wins; two rules with the same suffix and port are refused. At most 4096 rules, and the configuration file may be at most 256 KiB (262144 bytes): the layout above fills that at about 3,500 rules. A larger file is refused and the process does not start. |
| `state.path` | The state document, below. Keep it in a directory that only its writer can change. |
| `state.verify_key` or `state.unsigned` | Exactly one. The key is the raw 32-byte Ed25519 public key as hex. `"unsigned": true` reads the document without a signature and requires instead that it is a regular file owned by this process's account and not writable by group or others, in a directory that is owned by this process's account and not writable by group or others. |
| `state.refresh_ms` | How often the document is reread. Zero turns the timer off; `SIGHUP` always rereads it. |
| `state.max_future_skew_ms` | How far ahead of this process's clock a heartbeat may be dated. A heartbeat dated ahead by no more than this is read as age zero. One dated further ahead counts as unverified, and nothing runs. Only a heartbeat ahead of the clock is checked this way: one behind it simply ages. The default is 500, which is the most `REV-115` allows, and the process refuses a larger value. |
| `limits` | The socket server: concurrent connections (the sidecar opens one per question), the time one question may take, and how long open questions may finish after shutdown. |
| `log_level` | `info` (the default) or `debug`. See [Logs](#logs). |

Everything the sidecar's `rules` admit must be classified in `destinations`
or it is denied: the two tables are written together.

## Write the state document

The sidecar's question carries the agent's uid and nothing about the tree.
This process maps the uid to the tree through the state document, which is
also where it reads the tree's taint and kill state and the node's place on
the freshness ladder:

```json
{
  "body": {
    "v": 1,
    "heartbeat_unix_ms": 1765532400000,
    "trees": [
      {
        "agent_uid": 20001,
        "txn": "del-99481a0c-3e12-4b77-88c1-0029a8f71c44",
        "taint": { "known": { "untrusted_content": false, "sensitive_data": false } },
        "killed": false
      }
    ]
  },
  "signature": "<128 lowercase hex characters>"
}
```

- `heartbeat_unix_ms` is the signed time of the last revocation heartbeat the
  writer verified. Its age against this process's clock is the ladder:
  fresh under 2.5 s, warning to 5 s, restricted to 30 s, sustained partition
  to 15 min, contained beyond, and unverified when the heartbeat is dated
  more than `max_future_skew_ms` (at most 500 ms) ahead of the clock.
  **The writer has to refresh the document about once a second** for the node
  to stay fresh. A writer that stops is a node that restricts itself five
  seconds after the last heartbeat's signed time and contains itself fifteen
  minutes after it. A heartbeat dated ahead of the clock by no more than
  `max_future_skew_ms` is read as age zero, so the node stays fresh until the
  clock has passed the heartbeat's time by 2.5 s.
- `trees` lists one entry per agent uid, at most 4096. The file must fit
  within 1 MiB (1048576 bytes); a larger file is refused.
  `StateDocument::to_json` writes compact JSON, about 150 bytes a tree, so a
  full table fits. Pretty-printed with a two-space indent, a tree takes about
  270 bytes, and about 3,900 trees fill the file. A listed tree is one the
  writer has seen under that heartbeat and so is live unless `killed`.
  `taint` is `{"known": {...}}`, `"assumed"` or `"unknown"`; the last two
  count as fully tainted.
- `signature` is Ed25519 over the RFC 8785 canonical bytes of `body`. The
  library function `tatarus_engined::StateDocument::sign` produces it; the
  verify key in the configuration is the matching public key.

Replace the file atomically (write beside it and rename over it): a document
that cannot be read or does not verify at a reread leaves the previous one in
place, where it ages on the ladder. The timer logs that at `WARN` once, and
again only if the failure changes. At start the document must load and
verify, so that a wrong key or a wrong path is a refusal to start and not a
process that denies everything.
The file is opened without following a symbolic link and must be a regular
file. A link, a named pipe or a device is refused, so a pipe put in its place
cannot make a reread wait. For the same reason the document cannot come from a
ConfigMap, a Secret or a projected volume: the kubelet publishes the files of
those as symbolic links. Use a volume that the writer writes into directly, as
the `state` volume of the sample Pod is.

Each decision reads the tree and its heartbeat from the same document.
Timer and `SIGHUP` reloads run one at a time. During its lifetime the
process rejects a heartbeat older than the last usable one it loaded.
A heartbeat too far in the future does not advance that bound. Changes to
trees between heartbeats can share a timestamp, so the writer must publish
them in order. The process keeps no record of past heartbeats after restart.
The rule narrows what an old copy of the file can do. It does not close it:
a document with the same heartbeat as the latest one is taken, and so is any
document right after a restart. Someone who can write the file can still put
back an earlier tree list in those two cases, which is why the sample Pod
keeps the volume out of the sidecar's reach.

## Run

```bash
tatarus-engined check-config --config /etc/tatarus/engined.json
tatarus-engined serve --config /etc/tatarus/engined.json
```

If the Engine starts before the writer has published, `serve` exits, and the
kubelet restarts it after a delay that grows to five minutes. Have the writer
publish its first document before the Engine's first start.

`check-config` reads the configuration, builds the table and loads the
document once, opening no socket, and prints one line: the number of rules,
the number of trees, the heartbeat time and the ladder state. It can run
beside a serving process, which is what the readiness probe in the sample
Pod does.

`serve` does the same, binds the socket, and answers until `SIGTERM` or
`SIGINT`: the listener closes at once, open questions get `shutdown_grace_ms`,
and the socket file is removed. `SIGHUP` rereads the state document at once.

## What is decided

For each question, in this order, and every error on the way is a deny:

1. No tree is listed for the agent uid: deny.
2. The tree is killed: deny.
3. The destination is not in the table, or is `blocked`: deny. The default
   is deny.
4. The freshness ladder. A read (`GET`, `HEAD`, `OPTIONS`) of an
   `internal_record` is a read; any other request to an internal record, a
   `CONNECT` tunnel included, is a write; anything to an `external_sink` is
   treated as the highest-impact class. Fresh and warning permit all three.
   From restricted onward only internal-record reads on live trees run: no
   write, nothing to an external sink. Unverified runs nothing.
5. A `CONNECT` tunnel to an external sink from a tainted tree: deny. Bytes in
   a tunnel are never inspected, so the tunnel is named in the reason.
6. Any request to an external sink from a tainted tree: deny, with a reason
   that names the static taint floor. A tree whose taint is `assumed` or
   `unknown` is tainted. A `known` tree is tainted when either
   `untrusted_content` or `sensitive_data` is set. That is wider than the
   Cedar rule `tainted-sink-needs-approval` (`POL-102`), which acts on a
   `known` tree only when both are set, and then holds the call for approval.
   This process has no approval step: it denies.
7. Otherwise allow.

The sidecar receives `{"v":1,"decision":"allow"}` or
`{"v":1,"decision":"deny","reason":"..."}` with a reason of at most 256
bytes. A question that is not well formed (not JSON, another version, a
member this process does not know, a body over 4 KiB, another path or
method) is answered with a status that is not `200`, which the sidecar
treats as a protocol error: an outage and a `503` on its side, never a
decision.

### Open streams

The sidecar repeats the original question for each open stream. It measures
`limits.reauthorize_interval_ms` from the start of each check (default 60
seconds, which is also the maximum, and minimum one second). If the first
interval elapses during setup,
the sidecar waits for a fresh decision before relaying any bytes. Once the
Engine loads a kill, the next check denies the stream. A missing or late
answer also cuts the stream.

For a running stream, allow time for the writer to publish the kill, the
Engine to reload it (`state.refresh_ms` or an explicit reload), the next
sidecar check and its answer. With the default sidecar settings, budget
60 seconds for the interval and two seconds for the answer, plus scheduling
delay. Checks run serially. If `limits.authority_timeout_ms` exceeds the
interval, a pending check can delay the next one until that timeout.
See the [sidecar guide](../../deploy/sidecar/README.md) for the decision log.

### Decided here, and what needs the full Engine

This process decides locally and deterministically from its table and its
document. It does **not** evaluate Cedar policy, consult the budget ledger,
inspect request or response bodies, resolve the Registry's action classes
for a destination, or hold a live replica of the revocation stream. The
Engine's part of the eight-gate decision on a tool call (gates 4 to 8), the
live taint store and the revocation replica are separate components that this
process does not run; this process reads their conclusions from the document
its writer produces. Until the
Engine writes that document itself, the writer is the integration point, and
the document is trusted exactly as far as its signature.

## Logs

One line per event on standard error. At `info`: each denial with its reason
code, destination class, request kind and port, never the reason text and
never the destination host; a question whose body is oversized or is not a
question, by uid; refused peers only as a count, in a `WARN` line written
at most every ten seconds while serving; the first load of the document,
each `SIGHUP` reload, and the recovery after a failed reread (a routine
reread on the timer writes nothing); start and stop. The destination host of
any request, every allowed request, a request to another path or with another
method, and the uid, gid and pid of each refused peer are written at `debug`
only. Values a peer could have chosen are escaped so that they cannot end a
line.

Reason codes: `unknown_agent`, `tree_killed`, `destination_unknown`,
`destination_blocked`, `stale_freshness`, `tunnel_taint_floor`,
`taint_floor`.

## Limits

- **The state document stands in for the Engine's live view.** The node's
  revocation replica (`tatarus_revocation_state::revocation::Replica`) is
  fed by a stream from the Revocation service and needs the cluster's entry
  and freshness keys and a transport; `tatarusctl watch --dir` is such a
  feed. This process does not join that stream. The ladder it applies is
  only as current as the document's heartbeat time, and the writer of the
  document is trusted for the tree list, the taint and the kills. Who writes
  it, and from what, is the deployment's decision.
- **Liveness is listing.** The ladder's "live tree" is a tree that began
  before the last verified heartbeat. Here a tree is live when the document
  lists it and does not mark it killed; the document carries no start time.
- **One uid, one tree.** The sidecar reports the agent's uid from its own
  configuration, not from the kernel, and the document maps a uid to one
  tree. A Pod with several trees behind one uid is not expressible.
- **Classes are coarse.** `internal_record`, `external_sink` and `blocked`
  are the whole vocabulary; the Registry's action classes and effects are
  not consulted, and a read is a read by method alone.
- **Unsigned mode trusts the file's owner.** With `"unsigned": true` the
  only thing that vouches for the document is that this process's account
  owns it and the directory that holds it, and that nobody else can write
  either. It is for a pilot on one host.
- **The readiness probe cannot see a refused document.** `check-config` is a
  separate process and holds no earlier heartbeat, so it passes while `serve`
  keeps the document it has and refuses an older one. The refusal is a
  warning in the log of `serve`.
- **The heartbeat rule does not stop every replay.** The process keeps the
  newest usable heartbeat in memory and refuses an older one. It takes a
  document with the same heartbeat, and it knows nothing of the heartbeats
  before a restart. A kill that the writer publishes in a document with the
  same heartbeat as the one before, or a replay straight after a restart, is
  not protected by this rule. The volume that holds the document is the
  protection, and the signature only says who wrote a document, not when.
- **The sample Pod is not exercised in CI.** The integration tests in
  `crates/tatarus-engined/tests/` start the daemon on a temporary socket and
  drive it with the sidecar's own `UdsAuthority`; they do not run the
  manifest.
