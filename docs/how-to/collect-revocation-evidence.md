# Collect the rolling RC-6 revocation series

Use [revocation_capture.py](../../tools/traceability/revocation_capture.py) to
accumulate real measurements for the [Release 1a revocation contract](../release-contract.md#rc-6-new-authority-can-be-stopped-and-an-effect-is-bounded-at-the-resource).
It can start with the next drill or import an authenticated archive. It reads
files offline. The deployment operator runs the drills and independently
collects the gateway inventory, durable commit, issuer, dispatch, denial and
backend arrival records. Keep a synchronized time source and document clock
error, in-flight work, the route deadline and whether a backend operation can
be cancelled. A local CLI denial measurement alone cannot establish RC-6.

## Start a series

Use Python 3.12 with the [traceability dependencies](../../tools/ci/requirements-traceability.txt)
and a reviewed checkout in `POLICY`. Set `PRIVATE` to an existing private
directory on a persistent local filesystem with SQLite locking. Keep it
outside the checkout and under a dedicated operator account. Use the full
`COMMIT` and the `ENVIRONMENT` from the release request. Set `DEPLOYMENT` to the
[deployment manifest](qualify-release-1a.md#the-deployment-manifest) of the
installed release and `IMAGES` to the image inventory of its build. `init`
refuses any other file. Obtain `DEADLINE_NS` from the approved route
configuration.

```sh
set -eu
umask 077
state="$PRIVATE/rc6-history"
rc6() {
  python3 -I -B "$POLICY/tools/traceability/revocation_capture.py" "$state" "$@"
}
rc6 init --commit "$COMMIT" --environment "$ENVIRONMENT" \
  --deployment "$DEPLOYMENT" --image-inventory "$IMAGES" \
  --deadline-ns "$DEADLINE_NS"
rc6 status
```

Save the returned `candidate` with the release request. It includes the
deployment file digest. A new candidate or deadline requires a new series.
Keep the original observations, signatures, returned hashes and failures
in an independent protected archive. The local database is a working copy.
Its integrity depends on the operator and host. Never open a database
received from a supplier.

## Feed the operator's measurements

Use regular UTF-8 JSON files, each at most 32 MiB. Every input is an object
with `schema`, `scope` set to `measured`, and the exact `candidate` object.
The table lists all additional fields. Use integers for counts, times and
durations. Times ending in `_ms` use UTC epoch milliseconds except for
heartbeat age. Use opaque labels and keep secrets out of these files.

| Input schema | Additional fields | Collected from |
| --- | --- | --- |
| `tatarus.drill-roster.v1` | `effective_ms`, unique inventory label `roster` and nonempty array `gateways` of distinct gateway labels | Authenticated fleet inventory, including disconnected members |
| `tatarus.drill-minute.v1` | `deadline_ns` and a single `drill` object | One durable drill commit joined to every gateway and the resource |
| `tatarus.drill-boundary.v1` | `observed_ms` within the selected period and the `boundary` object | Separate stale and never-verified heartbeat checks |

The [drill row and boundary definitions](qualify-release-1a.md#rc-6-drill-series)
apply unchanged. A `drill` contains `commit_ms`, `roster`, `last_mint_ns` and
`gateways`. For each connected gateway collect `first_deny_ns`,
`last_dispatch_ns` and `last_arrival_ns` separately, as signed offsets from the
durable commit. A null event requires positive evidence that no such event
occurred. Missing telemetry leaves a gap. Never substitute the first denial
for the last dispatch. Review independent backend observations through the
route deadline.

Register the initial authenticated roster before collecting the first
minute. Register each later roster in effective order before importing its
first drill. Use a new roster name even when returning to an earlier topology.
Inventory changes cannot rewrite a previously recorded minute.

```sh
rc6 roster "$REVIEWED_ROSTER"
```

Have the deployment's evidence collector invoke the following command once
per completed UTC minute, after all observation intervals have closed and
the input has been authenticated. The scheduled drill itself needs exactly
one durable commit in each UTC minute. Store each receipt separately before
ingestion so a collector restart can resume with the original files.

```sh
rc6 record "$REVIEWED_MINUTE"
rc6 status
```

Monitor the exit code of every invocation. The store accepts one record per
commit minute, even when the process restarts. A duplicate fails. Malformed
or unbound inputs cannot fill a gap. Once a receipt is bound to a candidate,
deadline and slot with registered inventory, a failed drill occupies that
slot and blocks the window. Retain the failure and investigate. Never retry a
failed drill with a replacement result. Only an authenticated original can
fill a missing minute.

`status` reports the latest 43,200 closed minutes, including those before
collection began. It lists gaps as half-open ranges `[start_ms, end_ms)` in
`gaps_ms` and unsuccessful slots in `failed_slots_ms`. Alert on new gaps or
failures. The command can succeed while the population is incomplete.
`complete_population` is a coverage check only. The percentile and boundary
checks run at export.

## Import an authenticated archive

Use `import-day` to load up to 1,440 consecutive closed minutes in one
invocation. For a full 30-day window, use 30 daily files or smaller batches.
Obtain each SHA-256 digest from an independently authenticated manifest.
Verify the collector, signatures and actual measurements before import.
The digest check only compares bytes.

1. Register all historical rosters in effective order before loading minutes.
2. Supply a regular UTF-8 JSON Lines file of at most 32 MiB. Each line is
   one original `tatarus.drill-minute.v1` receipt, including its final LF.
   Use the exact bytes retained at collection. If originals span multiple
   lines or lack a trailing LF, use the single-file `record` command.
3. Import in time order and check the returned digest, half-open interval,
   newly imported count and exact matches against the manifest.

```sh
rc6 import-day "$REVIEWED_ARCHIVE" --archive-sha256 "$ARCHIVE_SHA256"
rc6 status
```

A digest mismatch, missing final LF or oversized archive stops the import
before the first write. A gap, duplicate minute within a file, malformed
line or conflicting receipt stops at that line and retains the verified
prefix. A bound drill that failed its checks occupies its slot permanently.
The importer continues through subsequent valid lines and exits nonzero
if any imported or matched minute failed. Check `failed_slots_ms` and
`gaps_ms` in `status` after any error.

After an interruption, replay the authenticated file. The importer counts
a receipt as `matched` only if the stored bytes and digest both match. It
cannot replace a receipt or clear a failed slot. The single-file `record`
command still refuses duplicates. A completed import alone says nothing
about the rolling p99 or the heartbeat checks.

## Export for independent review

After importing the last closed minute, use a new destination and the
separately authenticated heartbeat boundary file. Repeat the export to
a fresh location for a later rolling window.

```sh
rc6 export --boundary "$REVIEWED_BOUNDARY" --output "$PRIVATE/rc6-window"
```

The command assembles 30 ordered daily files and runs the same evaluator as
the release qualifier before publishing `RC-6.00` through `RC-6.29` and
`RC-6.capture`. It checks all gateway pairs, counts disconnected nodes,
computes the dispatch p99 over every connected pair and enforces the strict
one-second threshold. It also checks the mint and arrival bounds and both
heartbeat cases. Discard any incomplete output after interruption.

Compare the printed capture digest and measurements with the independent
archive. The command always reports `release_authorized` as false. It leaves
the `RC-6` acceptance index to the reviewer. Follow the
[index and review procedure](qualify-release-1a.md#files-in-proofs) and run
`check_observations --claim RC-6 --include-series` there to retain the slowest
gateway for every minute. No collection command updates the dashboard.
