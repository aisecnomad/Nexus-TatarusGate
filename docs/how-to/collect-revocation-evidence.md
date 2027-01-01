# Collect the rolling RC-6 revocation series

Use [revocation_capture.py](../../tools/traceability/revocation_capture.py) to
accumulate real measurements for the [Release 1a revocation contract](../release-contract.md#rc-6-new-authority-can-be-stopped-and-an-effect-is-bounded-at-the-resource).
It can start with the next drill or import an authenticated archive. It reads
files offline. The deployment operator runs the drills and independently
collects the gateway inventory, durable commit, issuer, dispatch, denial and
backend arrival records. Keep a synchronized time source and document clock
error, in-flight work, the route deadline and whether a backend operation can
be cancelled. A local CLI denial measurement alone cannot establish RC-6.

## Check journal headroom and subscriber versions

The revocation journal now accepts at most 63,200 signed entries. Automated
writes still have an 8,000-entry lifetime pool; raising the total bound did not
expand that quota. The production series needs 43,200 distinct commits. Budget
all 8,000 possible automated writes and at least 2,000 further operator kills:
before the first drill, a conservative verified head is **at most 10,000**
(`63,200 − 43,200 − 8,000 − 2,000`). Reduce that starting bound if the plan
expects more non-drill operator writes. A test-environment series needs 60
commits. A covered or repeated kill does not append and cannot fill a minute.

Use `tatarusctl revocation-checkpoint` with the commissioned authority's Unix
socket, cluster and pinned entry and freshness public keys to obtain a verified
`sequence` and `hash`. Pass the independently retained prior head with
`--checkpoint` when one exists. Preserve the output separately. For a newly
initialized empty journal, the head is zero by construction; this command
returns a head only after the first signed entry. Subtract the verified
sequence from 63,200 and record the calculation in the reviewed collection
plan. Repeat the check during the series and alert well before the remaining
slots reach the number of minutes left plus the 8,000 automated and 2,000
additional operator writes budgeted above. The
collector itself does not check journal capacity.

Drills issued through `tatarusctl kill` have **operator origin**. They consume
the same finite slots as emergency kills, including the 55,200 slots protected
from automated writes; under the default policy, the authority refuses
`reason_code == "drill"` writes that would consume the final 2,000 emergency
slots. Non-drill operator kills do not have that guard. Do not replace a
journal to make room: the replacement would omit old kills.

Upgrade every authority, subscriber and operator CLI to the 63,200-entry build
**before** the journal reaches sequence 10,001. The previous build's replicas reject a
record beyond 10,000 and withhold freshness; a mixed-version fleet cannot
complete the series. Verify that each upgraded subscriber has replayed the
complete signed history and has a fresh heartbeat before advancing beyond
the old limit. The new build accepts retained heads from the old range, but
this is not a tested zero-downtime rolling upgrade. A restart still replays
the whole journal, so measure startup time and memory on the chosen nodes.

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

Choose the profile before collecting measurements. Use `production` for
30 days or `test-environment` for the [60-minute test](qualify-test-environment-1a.md).
Set `PROFILE` to that exact name. Each profile needs its own store.

Before scheduling new drills, check the journal that will record them. Set
`REQUIRED_FREE_SLOTS` to the number of planned minutes plus the space you need
for other kills during the window. A new production window requires at least
43,200 slots. A new test-environment window requires at least 60. Run the check
as the authority's operator, using its local socket directory and independently
pinned public keys. The example uses the default journal budget. If the
authority uses a [custom journal budget](size-revocation-history.md), add
`--journal-budget "$JOURNAL_BUDGET"` to the command below, setting
`JOURNAL_BUDGET` to the same plan file used by `tatarusctl serve`. The
authority refuses a capacity preflight when the entry limits differ.

```sh
tatarusctl revocation-checkpoint --dir "$REVOCATION_SOCKET_DIR" \
  --cluster "$REVOCATION_CLUSTER" --key "$REVOCATION_ENTRY_PUBLIC_KEY" \
  --freshness-key "$REVOCATION_FRESHNESS_PUBLIC_KEY" \
  --require-free-slots "$REQUIRED_FREE_SLOTS"
```

The command gives the signed history up to 30 seconds to replay. When the plan
fits, it reports the verified `head`, total `capacity`, `free_slots`,
`required_free_slots`, `automated_pool`, `emergency_reserve`, and
`conservative_drill_slots`. The default `tatarusctl serve` journal caps at
63,200 records (8,000 automated pool, 2,000 emergency reserve, leaving 53,200
drill slots on an empty journal), so an empty journal fits a 30-day
43,200-minute drill window. Because `revocation-checkpoint` reads only the
verified `head` sequence, `conservative_drill_slots` assumes the automated pool
is untouched. Keep the existing journal and its durable kills. Other writes can
consume slots after the check. Automated kills have separate admission pools.

```sh
set -eu
umask 077
state="$PRIVATE/rc6-history-$PROFILE"
rc6() {
  python3 -I -B "$POLICY/tools/traceability/revocation_capture.py" "$state" "$@"
}
rc6 init --profile "$PROFILE" --commit "$COMMIT" --environment "$ENVIRONMENT" \
  --deployment "$DEPLOYMENT" --image-inventory "$IMAGES" \
  --deadline-ns "$DEADLINE_NS"
rc6 status
```

Save the returned `candidate` and `profile` with the release request. The
candidate includes the deployment file digest. Each later command reads and
reports the stored profile. A new profile, candidate or deadline requires
a new series.
Keep the original observations, signatures, returned hashes and failures
in an independent protected archive. The local database is a working copy.
Its integrity depends on the operator and host. Never open a database
received from a supplier.

An existing store created before profiles were available reports
`legacy_store: true`. It keeps its 30-day production rules and accepts
only the original untagged inputs. Continue using its existing directory
without running `init` again. Do not relabel archived receipts. The
observation checker refuses its export unless the `deployment_sha256` in its
`candidate` is the digest of the [deployment manifest](qualify-release-1a.md#the-deployment-manifest).

## Feed the operator's measurements

Use regular UTF-8 JSON files, each at most 32 MiB. Every input is an object
with `schema`, `scope` set to `measured`, and the exact `candidate` object.
New stores require a matching top-level `profile` on every roster, minute
(including every archive line) and boundary file.
The table lists all additional fields. Use integers for counts, times and
durations. Times ending in `_ms` use UTC epoch milliseconds except for
heartbeat age. Use opaque labels and keep secrets out of these files.

| Input schema | Additional fields | Collected from |
| --- | --- | --- |
| `tatarus.drill-roster.v1` | `effective_ms`, unique inventory label `roster` and nonempty array `gateways` of distinct gateway labels | Authenticated fleet inventory, including disconnected members |
| `tatarus.drill-minute.v1` | `deadline_ns` and a single `drill` object | One durable drill commit joined to every gateway and the resource |
| `tatarus.drill-boundary.v2` | `observed_ms` within the selected period and the `boundary` object | Per-gateway read probes and separate stale and never-verified checks |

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

### Derive a connected minute from UTC timestamps

Use [drill_timestamps.py](../../tools/traceability/drill_timestamps.py) for a
minute in which every gateway stayed connected and every dispatch has an
independent backend arrival. The adapter runs offline. It takes no credentials
and issues no requests. It rejects fixtures, missing telemetry, ambiguous
ordering and unmatched requests. Keep disconnected observations, confirmed
timeouts and failed drills in the operator's original evidence process.
Never omit a failed minute or rerun a drill to replace it.

Before the drill, register the roster and retain an authenticated schedule of
request IDs and gateways. Schedule a successful control before the kill on
each gateway and continue the same workload across the kill until revocation
denials are observed. Review the offered rate and sampling gaps separately.
HTTP response counts do not locate the final dispatch. Record the durable
commit at the authority, issuance at the issuer, routing decisions at the
gateway and arrivals at the resource. Use distinct observer identities and
preserve their clock calibration, logs and signatures. Group only events for
the same drill and revocation target. Use opaque identifiers, never token
bytes or request bodies.

Store six UTF-8 JSON objects in a private directory outside the checkout.
Authenticate the manifest digest independently of the directory. Each file
has the standard `candidate`, `profile`, `scope` set to `measured`, and
`roster` label. Keep the original registered `roster.json` in
`tatarus.drill-roster.v1` format. The other five files also share the exact
`drill_id`, `slot_ms` (UTC minute start) and approved `deadline_ns`.

- `manifest.json` has schema `tatarus.drill-timestamps.v1`. Its `requests`
  maps each scheduled request ID to its gateway. Its `sha256` maps `roster`,
  `authority`, `issuer`, `gateways` and `backend` to the lowercase SHA-256
  digests of those five files including their original line endings.
- Each remaining file has schema `tatarus.drill-events.v1`, its filename
  stem as `role`, a distinct `source` label, `complete` set to true, positive
  integer `clock_error_ns`, `from_ns`, `through_ns` and an `events` array.
  The error is the maximum absolute clock uncertainty across that stream,
  including timestamp resolution. Coverage must include the whole slot
  after accounting for clock error. The backend must continue through one
  additional route deadline. Wait for all intervals to close.

Every event has `at_ns` in absolute UTC epoch nanoseconds and the indicated
`kind`. Use JSON integers without passing timestamps through floating point.
Each stream covers the same drill, even if its events arrive out of order.

| File | Event kind | Other required event fields |
| --- | --- | --- |
| `authority.json` | Exactly one `durable_kill` | None |
| `issuer.json` | `mint` | Unique `mint_id` |
| `gateways.json` | `dispatch` or `revoked_deny` | `gateway`, `request_id`, `mint_id` |
| `backend.json` | `arrival` | `gateway`, `request_id` |

A dispatch means the gateway actually sent the request. A denial must
specifically be due to revocation. Every scheduled request must have one
gateway event linked to an observed mint. Every observed mint must be used
by the scheduled workload. Every dispatch must match one
arrival for that request and gateway, even if another request arrived first.
Both the earliest possible arrival and latest possible arrival must fit that
dispatch's route window. Each reported offset uses the latest plausible event
time minus the earliest plausible durable commit. Only `commit_ms` is rounded
down to milliseconds. The original nanosecond observations remain necessary
for independent review.

Set `TIMESTAMPS` to the directory, `MANIFEST_SHA256` to its separately
authenticated manifest digest and `REVIEWED_MINUTE` to a fresh file path
in the private directory. With the shell settings above, run the adapter
before the usual `rc6 record` step.

```sh
python3 -I -B "$POLICY/tools/traceability/drill_timestamps.py" "$TIMESTAMPS" \
  --manifest-sha256 "$MANIFEST_SHA256" --output "$REVIEWED_MINUTE"
```

Archive the printed manifest and minute digests alongside the original
records. The adapter checks byte identity, roster coverage, event joins
and timing bounds. It cannot authenticate observers, prove log completeness
or validate the claimed clock errors. The reviewer must verify those inputs
and the predeclared schedule. A derived receipt alone cannot qualify RC-6.

### Record one authenticated minute

Have the deployment's evidence collector invoke the following command once
per completed UTC minute, after all observation intervals have closed and
the input has been authenticated. The scheduled drill itself needs exactly
one durable commit in each UTC minute. Store each receipt separately before
ingestion so a collector restart can resume with the original files.

```sh
rc6 record "$REVIEWED_MINUTE"
rc6 status
```

### Supervise a continuous series

For unattended ingestion use `follow` in place of repeated `record` calls.
Run it under the collector account with a private inbox outside the checkout.
Set `FIRST_SLOT_MS` to the start of the first UTC minute in milliseconds,
at most one minute ahead. After authenticating each complete receipt, publish
it under its commit minute as `$INBOX/<slot_ms>.json` by atomic rename from
a private file on the same filesystem. Use mode 0700 for the directory and
0600 for each file. Retain the originals across restarts. No other account
should have write access anywhere on the path.

```sh
rc6 follow "$INBOX" --start-ms "$FIRST_SLOT_MS"
rc6 status
```

The monitor waits for each minute to close and allows up to 60 seconds
for publication. Use `--grace-ms` to shorten the wait or `--minutes` to
monitor part of the profile window. It commits each slot separately.
Alert on a nonzero exit. A missing file, clock step over one second while
waiting, failed drill or conflicting receipt stops the monitor. Investigate
before resuming from the same start with the original files. A restart
matches prior bytes and can ingest late evidence. It cannot prove timely
delivery. Keep independent monitoring records. Schedule the actual drill
separately. The monitor has no authority to revoke credentials, authenticate
measurements, export a window or approve a release.

### Check coverage

Monitor the exit code of every invocation. The store accepts one record per
commit minute, even when the process restarts. A duplicate fails. Malformed
or unbound inputs cannot fill a gap. Once a receipt is bound to a candidate,
deadline and slot with registered inventory, a failed drill occupies that
slot and blocks the window. Retain the failure and investigate. Never retry a
failed drill with a replacement result. Only an authenticated original can
fill a missing minute.

`status` reports the latest 43,200 closed UTC minutes for production or 60
for the test environment, including those before collection began.
It lists gaps as half-open ranges `[start_ms, end_ms)` in
`gaps_ms` and unsuccessful slots in `failed_slots_ms`. Alert on new gaps or
failures. The command can succeed while the population is incomplete.
`complete_population` is a coverage check only. The percentile and boundary
checks run at export.

## Import an authenticated archive

Use `import-day` to load consecutive closed minutes. One invocation accepts
up to 1,440 minutes for production or 60 for the test environment.
For a full 30-day window, use 30 daily files or smaller batches.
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

Production also requires `REVIEWED_RENEWALS`, a canonical UTF-8 JSON file no
larger than 32 MiB with schema `tatarus.renewal-evidence.v1`, the exact
`candidate`, `scope: "measured"`, `profile: "production"` and an ordered
`states` array of at most 512 objects. Each state has `observed_ms`, the
`values`, `nodes` and `pods` inventories collected at that time,
`staged_inputs`, and `review`. The first observation is no more than one minute
before the first drill. Gaps between observations may not exceed six hours;
the final observation must follow the last drill, occur within six hours of
the window end, and cannot be in the future. Keep the source inventories
and their independently authenticated provenance with the review record.
The file uses sorted JSON keys, no extra whitespace and one final LF, as
`renewal_evidence.encode` writes it. Duplicate members and non-finite numbers
are refused.

`staged_inputs` maps **each** active Secret or ConfigMap source, including
chart default names omitted from Helm values, to the SHA-256 of its reviewed
staged input; for example,
`identitySecrets.processor` and `configMaps.processor` are separate keys.
`inputRevision` is a restart marker and has no input digest. Each `review`
object has `reviewer` and `record_sha256`, the digest of a separately retained
review record. A changed input digest or source name needs a distinct review
record. The tool checks these bindings, the relevant Pod volume mounts and
stage copy arguments, and requires a new consuming Pod UID after a source
change. It also checks that each reported deployment matches the candidate.
The last snapshot must exactly match the final hash-pinned Node and
Pod inventories in the cluster record. It does not authenticate the reviewer,
the cluster inventory or the input contents. An independent reviewer must
verify the source records and signatures. Include only names and digests for
Secrets: never place a credential or key in this file, Helm values or Pod
inventories.

```sh
if [ "$PROFILE" = production ]; then
  rc6 export --boundary "$REVIEWED_BOUNDARY" --output "$PRIVATE/rc6-window-$PROFILE" \
    --renewals "$REVIEWED_RENEWALS" --deployment "$DEPLOYMENT" --image-inventory "$IMAGES"
else
  rc6 export --boundary "$REVIEWED_BOUNDARY" --output "$PRIVATE/rc6-window-$PROFILE"
fi
```

The command runs the release evaluator before publishing `RC-6.capture`
and its ordered data files. The capture and its `observations` both record
the profile. Both profiles enforce the mint and arrival bounds, both
heartbeat cases and a dispatch p99 strictly below one second.

- Production publishes `RC-6.00` through `RC-6.29` and `RC-6.renewals`, counts
  disconnected gateways and computes the p99 across all connected pairs.
- The test environment publishes one file, `RC-6.00`. Every gateway must
  have a connected sample in all 60 minutes. The p99 for each gateway is
  its slowest sample. The result reports `supports_thirty_day_claim: false`.

Discard incomplete output after an interruption.

Compare the printed capture digest and measurements with the independent
archive. The command always reports `release_authorized` as false. It leaves
the `RC-6` acceptance index to the reviewer. Follow the
[index and review procedure](qualify-release-1a.md#files-in-proofs) and run
`qualify_1a.py` with the same `--profile` and `--claim RC-6 --include-series`
to retain the slowest gateway for every minute. No collection command updates
the dashboard.
