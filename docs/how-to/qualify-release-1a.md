# Check Release 1a observations

Collect observations for the [one-cluster path](../release-contract.md#the-path)
from the named candidate deployment you are authorized to test. Keep the
manifest, five binary hashes, backend
journal, floor, service inventory, time source, collection plan and independent
receipts under change control. Do not put credentials, real customer data or
private evidence in Git. Retain failed runs as well as the selected run.

The [engineering installation guide](install-pre-release-1a.md) maps each
claim to its required observation and describes the artifact, configuration
and state boundaries to retain. Installing its chart or passing its build
checks does not create a deployment result. The
[test-environment sequence](qualify-test-environment-1a.md) is the named
profile for a single-host kind cluster. Its count is separate from
production.

A newly provisioned isolated test cluster can be the named environment if
its nodes are separate machines. Record what was actually installed there and
submit observations for individual claims as they become available. A
different cluster, manifest or commit needs its own record.

The [retained test cluster](../../deploy/rehearsal/host/README.md) is a
rehearsal. kind runs its three nodes as containers on one Docker host, so
they share one kernel and one failure. Use it to rehearse collection. The
checker refuses its inventory as [the cluster record](#the-cluster-record)
of a deployment, and a result from it stays integration evidence.

The same path, candidate identity, manifest and observation requirements
apply to a disposable environment. The separate
[Phase 0 reference benchmark](../ci-gates.md#paired-phase-0-reference-measurements)
requires eight effective CPUs; [RC-10](measure-route-latency.md) records the
hardware profile of the deployed route. RC-6 still requires the full rolling
30-day drill series. Short local rehearsals remain integration evidence.

Use a separate, reviewed checkout for `POLICY`. Use the pinned traceability
dependencies and Python 3.12. Set `COMMIT` to the full candidate revision,
`DEPLOYMENT` to the [deployment manifest](#the-deployment-manifest) of the
installed release and `IMAGES` to the `distribution.json` of the
[verified build](verify-pre-release-1a.md) it was installed from. Set
`ENVIRONMENT` from the release request. Authenticate the evidence before
staging it under `PROOFS`. Run at the root of your own clone of the canonical
repository containing `COMMIT`. The checker reads that commit's Cedar floor
through Git and refuses RC-2 and RC-8 when it cannot find the floor. It
cannot authenticate a clone supplied by someone else. Use a fresh private
directory outside the clone for `OUT`. Write nothing into the clone.

```sh
set -eu
umask 077
check_observations() {
  python3 -I -B "$POLICY/tools/traceability/qualify_1a.py" \
    --profile production \
    --deployment "$DEPLOYMENT" --image-inventory "$IMAGES" \
    --commit "$COMMIT" --environment "$ENVIRONMENT" --proofs "$PROOFS" "$@"
}
check_observations --claim RC-3
check_observations --include-series > "$OUT/observations.json"
```

The first command checks one claim in isolation. Repeat `--claim` to check
several. RC-7 has to recover another operation than the RC-5 read, so name RC-5
with it. RC-9 reconciles the operations of both, so name all three. The second
command requires all ten, joins the reviewed operations across claims and includes the
slowest connected gateway per drill. Both first require an accepted
[cluster record](#the-cluster-record). Any missing or inconsistent input stops
the check with nonzero status. Discard incomplete output. On success the output contains
candidate, proposed results, index hashes and computed measurements.
`release_authorized` is always false. The checker contacts no service and
writes no acceptance status.

Compare every result to the authenticated source, including the deployment
inventory, full population of calls, policy and outages. A checker cannot
establish who collected a file, that a dependency was away during its RC-10
condition, or that the image inventory is the signed one. Obtain independent
review of these facts. Record accepted observations and their conditions under the
[dashboard procedure](../traceability/acceptance.md). The [candidate
preflight](review-release-candidate.md) repeats the checks before signing.
A new attempt requires an updated index and new reviews.

## Files in PROOFS

Use UTF-8 JSON, unique object keys, regular files up to 32 MiB each, lowercase
SHA-256 hex digests and integer counters. Use opaque labels for identities,
destinations and operations. Keep the label mapping with the reviewer. An
example of each data structure is in the
[offline fixture](../../tools/traceability/test_qualify_1a.py). Its synthetic
values and shortened window are for unit tests only.

Each file named `RC-1` through `RC-10` is an index with four fields.

| Field | Meaning |
| --- | --- |
| `schema` | `tatarus.release-evidence.v1` |
| `claim` | File name |
| `result` | Exact [acceptance result](../traceability/acceptance.md#interpreting-results), with candidate, level, conditions, outcome and stable evidence link |
| `capture_sha256` | Digest of the corresponding file with the suffix `.capture` |

For RC-1 through RC-9, the capture fields are `schema` equal to
`tatarus.capture.v1`, `claim`, the same `candidate`, `scope` equal to
`measured`, `profile` matching the cluster record, and `observations` as
specified below. For RC-10 the original route capture pins the profile
through its reviewed plan digest. The verifier accepts only a passing observation on
the declared deployment. Keep lower-level evidence and failed runs in the
engineering register and evidence store.

## The cluster record

A claim is shown on the path only when the deployment ran on separate
machines. Save the node and Pod inventory of the cluster under test while the
observed release is installed, and check it before collecting anything else.

```sh
kubectl get nodes -o json > "$PROOFS/cluster.nodes"
kubectl get pods --namespace "$NAMESPACE" -o json > "$PROOFS/cluster.pods"
python3 -I -B "$POLICY/tools/traceability/cluster_record.py" \
  --profile production \
  --nodes "$PROOFS/cluster.nodes" --pods "$PROOFS/cluster.pods"
```

The file `cluster` commits to both inventories for one candidate.

| Field | Meaning |
| --- | --- |
| `schema` | `tatarus.cluster-record.v1` |
| `candidate` | The same `candidate` as every capture. Its `deployment_sha256` is the digest of the [deployment manifest](#the-deployment-manifest) |
| `scope` | `measured` |
| `profile` | `production` or `test-environment`. The checker requires the same profile on the command line. |
| `nodes_sha256` | Digest of `cluster.nodes` |
| `pods_sha256` | Digest of `cluster.pods` |

With the production profile the observation checker refuses the record, and with
it every claim, in the cases below. The command above checks the first four of
them. The command that writes the [deployment manifest](#the-deployment-manifest)
checks the others.

* the cluster has fewer than three nodes, or a node is not Ready
* a node was created by kind (`providerID` starting `kind://`)
* two nodes report the same `bootID`, `machineID` or `systemUUID`, or a node
  reports none. Containers on one host read the same kernel boot ID whatever
  their names, so this also refuses other tools that run nodes as containers
* the namespace does not hold exactly three Running Pods labelled
  `app.kubernetes.io/component=wal`, as the
  [chart](../../deploy/helm/tatarusgate/README.md) labels its log replicas,
  each on a different listed node
* a container of the release runs another image than the image inventory lists
  for it, its Pod names the image by a tag alone, or its node reports no image
  digest. Init containers and sidecars count
* a workload or a container of the release is missing, or the namespace holds a
  Pod or a container that the inventory does not list. Such a Pod could mount
  the release's Secrets, so run callers and measuring tools in other namespaces
* a workload has a second Pod during rollout, fails to finish staging or has
  a container that is not ready and running on a listed node
* the container role or command differs from the chart, or a production
  processor uses a test-only approval or custody option
* a container's arguments are not those that the chart renders from the values
  of the manifest, in the same order. The one exception is the
  test-environment profile: the processor of an armed deployment may set the
  options of the [approval pilot](../release-1a-approval-pilot.md#start-one-attempt)
  and its two test-only switches, and nothing else. The connector of that
  deployment may then also set `--annotation-task` once, to an absolute path,
  for its own copy of the task. This only lets such a deployment be recorded.
  The chart mounts no pilot or task files, so it does not complete
  `annotate_record` there ([known limit QL-19](../kernel/known-limits.md#release-artifacts-and-qualification))
* a Pod differs from the chart's Pod in a volume, mount, variable, hook, probe,
  port, securityContext, host namespace, service account, host alias or another
  member that decides what runs, or keeps state in an `emptyDir` where the chart
  uses a claim. Members that only choose a machine or repeat a Kubernetes
  default are let through, as are CPU, memory and ephemeral storage amounts.
  The Secret and ConfigMap names that a renewal replaces are not compared
* `spiffeCsi` is enabled and its `mountPath` is not a directory of its own under
  `/run/`. The driver serves what that directory holds, so elsewhere it could
  replace a program, a library or a staged input
* a node runs another Kubernetes version than the manifest names, or the Pods are
  in another namespace
* the processor or the connector is not started with the trust roots, the WAL
  access document or the adapter setting of the manifest.

The [test-environment profile](../adr/0035-pre-release-1a-test-environment-qualification.md)
accepts a three-node kind cluster, whose nodes share one machine. Every case about
readiness, the log replicas, the containers and the manifest applies to it
unchanged. Only the test environment permits the approval pilot and its
evaluation custody flags. Pass `--profile test-environment`. That profile
cannot satisfy a production review.

A refusal gives every reason at once. It names workloads and containers of the
chart, and no node or Pod. On success the output of `check_observations` includes
the record digest and the image digest of every container under `cluster`, and
the [candidate preflight](review-release-candidate.md) signs the record digest as
`cluster_sha256`.

RC-9 requires armed security adapters. The checker refuses receipt claims for
evaluation deployments. A manifest that selects an adapter configuration
does not establish that the required peers are present. The processor
reaches OPA and the receipt ledger over Unix sockets in its own Pod. The record
checks both containers of an armed processor
([QL-4](../kernel/known-limits.md#release-artifacts-and-qualification)).

When installing the distribution, pass its `image-values.yaml` to Helm to pin
the exact Envoy Linux amd64 manifest selected from the stock image index.
The running image is the one that the kubelet reports as `imageID`. The node has
to report the digest that the Pod names. A runtime that reports another digest for
the same image, such as the platform manifest of a multi-platform index, or none
for an image imported without its repository digest, is refused. There is one
exception. containerd reports the Envoy image index for the gateway once the node
also holds that index, so the gateway's `imageID` can be the `envoy_index` of the
image inventory. Its Pod still has to name the platform manifest, which the build
read out of that index.

The record is what the collector saved. The checker cannot establish who
saved it, that it was not edited, or that the observations came from the
cluster it describes. Virtual machines on one physical host each run their own
kernel and pass, although they share that host's failure. A cluster whose
machines were cloned with one `machine-id`, or whose firmware reports no
system UUID, is refused until that is corrected. The independent reviewer
compares the record with the provider's own inventory.

## The deployment manifest

`deployment_sha256` in every capture is the digest of one file, the deployment
manifest. It identifies the installed release.

| Field | Content |
| --- | --- |
| `schema` | `tatarus.deployment-manifest.v1` |
| `release`, `namespace` | Name of the Helm release and its namespace |
| `kubernetes_version` | The version that the kubelet of every node reports |
| `chart_sha256` | Digest of the chart archive of the build |
| `image_inventory_sha256` | Digest of the build's `distribution.json`. That file lists the image digest of every container and the digest of each program in the services image |
| `values` | The values the release runs with, including the image references, `trustRootsSha256`, `walAccess` and the adapter setting |

Install the release from the chart archive and the image of one signed build:
[verify the build](verify-pre-release-1a.md), unpack
`engineering-distribution.tar` and use the files next to `distribution.json`.
Switch the `bootstrap` values off again after the first start. Then save the two
inventories of the cluster record and write the manifest.

```sh
IMAGES=/absolute/engineering-distribution/distribution.json
helm get values "$RELEASE" --namespace "$NAMESPACE" --all -o json > "$OUT/values.json"
python3 -I "$POLICY/tools/traceability/deployment_manifest.py" \
  --profile production --image-inventory "$IMAGES" --values "$OUT/values.json" \
  --nodes "$PROOFS/cluster.nodes" --pods "$PROOFS/cluster.pods" \
  --release "$RELEASE" --namespace "$NAMESPACE" > "$DEPLOYMENT"
```

The command writes a manifest only when the cluster runs what the manifest says.
Discard the empty file of a refused run. The same deployment always gives the same
bytes. After each input renewal and after the last observation, collect fresh
Node, Pod and Helm-values inventories outside `PROOFS`. Run the same command with
`--expected-manifest "$DEPLOYMENT"` and the fresh input paths. It refuses a
changed candidate before printing the new manifest. Compare its output byte for
byte with `$DEPLOYMENT` and retain the inventories and comparison result.

```sh
helm get values "$RELEASE" --namespace "$NAMESPACE" --all -o json > "$OUT/values-renewed.json"
kubectl get nodes -o json > "$OUT/nodes-renewed.json"
kubectl get pods --namespace "$NAMESPACE" -o json > "$OUT/pods-renewed.json"
python3 -I "$POLICY/tools/traceability/deployment_manifest.py" \
  --profile production --image-inventory "$IMAGES" \
  --values "$OUT/values-renewed.json" --nodes "$OUT/nodes-renewed.json" \
  --pods "$OUT/pods-renewed.json" --release "$RELEASE" --namespace "$NAMESPACE" \
  --expected-manifest "$DEPLOYMENT" > "$OUT/deployment-renewed.json"
cmp "$DEPLOYMENT" "$OUT/deployment-renewed.json"
```

The candidate manifest is the logical `tatarus.deployment-manifest.v1` file
written above, not a rendered Kubernetes Pod template. It leaves out the
values that name Secrets and ConfigMaps, and `inputRevision`. A renewal of
certificates, keys or staged files that replaces only those can keep the same
candidate even when the chart renders replacement Pods. The chart takes no
secret as a value. Any other change of a value, the chart, an image or the
Kubernetes version makes another candidate, and captures of the former one no
longer count for it. For RC-6, choose a WAL access document that stays valid
for the whole 30 days: its digest is part of the manifest.

A cluster does not show which chart archive it was installed from. The manifest
takes `chart_sha256` from the build, and the checker compares what the cluster
does show. The contents of the staged Secrets and ConfigMaps, such as the policy
bundle and the adapter configuration, are not covered. Before each renewal,
review the old and new input digests and signer identities, and retain that
evidence with the capture series. A matching candidate digest does not authorize
an unreviewed change to staged policy, trust roots, audit keys or adapters.

## Observation fields

Each named case below has `attempts` and `accepted`. Record a positive number
of attempts. For a positive case every attempt must produce the expected event.
For a negative case the event count must be zero.

The chart cannot complete `annotate_record` today, so the cases below that need
an approved annotation cannot be observed on it
([known limit QL-19](../kernel/known-limits.md#release-artifacts-and-qualification)).

* **RC-1** records backend handler arrivals. Positive cases are `connector_read`
  and `connector_annotation`. Negative cases are `workload`, `proxy`,
  `workload_with_credential` and `proxy_with_credential`. Use the independently
  collected backend record, including all scheduled cases.
* **RC-2** contains `floor_sha256` of the installed Cedar source and `checks`
  for dispatch. Positive is `permitted`. Negative cases are `floor_denial` and
  `evaluation_error`. The reviewed source must match the installed floor. Run
  `tatarusctl policy verify` on the bundle that the processor mounts. It prints
  the digest of the bundle's floor as `floor_sha256`.
* **RC-3** contains the reviewed `root_scopes` map of audiences to allowed
  scope arrays, ordered `hops` and negative acceptance `checks` for
  `extra_audience`, `wider_scope`, `later_expiry` and `wrong_key`.
  For each exchange provide a unique `id`, `parent_audience`, `parent_scopes`
  array, `audiences` array, `expected_audience`,
  `caller_key_sha256`, `bound_key_sha256`, `issued_ms`, `expires_ms`,
  `parent_issued_ms`, `parent_expires_ms`, and arrays `granted_scopes` and `permitted_scopes`.
  Derive the last array independently from the approved destination mapping.
  Record the original issue time of every parent from its verified token.
  Earlier captures without that field need a fresh measurement. A short
  remaining lifetime at exchange cannot prove the original lifetime.
  Parent and child tokens each need nonempty scopes and a lifetime of at
  most 60 seconds. Use the reviewed grant for each destination. A child
  returning to an audience must stay within the latest scope held there,
  even after intervening exchanges to other audiences. Compare each parent
  to the preceding child and account for clock error.
  Record one to eight exchanges. For more than three, include the Registry
  `callee_kind` on every exchange. Shorter chains may omit it. Each `agent`
  or `agentic_tool` spends one hop, up to three total. A `tool` or `model`
  spends none. Treat a tool without an explicit non-agentic designation
  as `agentic_tool`. Verify the tree's actual budget separately.
* **RC-4** records dispatch. Positive is `granted`. Negative cases are
  `outside_task` and `benign_override`.
* **RC-5** contains negative effect `checks` for `changed_body`,
  `changed_destination`, `changed_operation`, `without_approval` and
  `wrong_approval_origin`. Under `operations` supply
  both `read` and `annotation`. For each, compare the same `operation` ID,
  `body_sha256` and `audience` at `decision`, `intent`, `mint`, `dispatch`
  and `backend`. Derive these independently at each boundary. The receiver's
  own journal must establish the effect. The annotation also requires
  `verified_approval` with that same three-field binding. Derive it from
  independently verified records of the human ceremony. Verify the user,
  retained approver public key, expected origin and relying party, approved
  canonical arguments, preview, idempotency key and operation-to-ticket link
  before reconstructing the authorized body and audience. Keep the originals
  under separate custody. Never copy the decision into this field as evidence.
  The offline checker compares bindings only. It cannot authenticate the
  reviewer, infer human presence or qualify a simulated authenticator.
* **RC-6** uses the drill format below.
* **RC-7** includes positive `checks` for `caller_notified` and
  `restart_reconciled` and negative dispatch checks for `without_intent_quorum`,
  `dependent_while_unknown` and `dependent_after_restart`. Observe the same
  protected transaction before and after restart while its original outcome
  is still unknown. For `duplicate_effect`, count attempts to redeliver the
  original operation and count only additional backend effects as accepted.
  Require zero. Preserve the operation and idempotency key until reconciliation.
  Older captures without these controls require fresh observations.
  Record the recovered annotation's `operation` ID, `pending` and `recovered`
  signed outcome digests, `backend_effects`, `missing_before` and `missing_after`.
  Verify one effect and a transition from one missing outcome to zero across
  restart. The drill can reuse the RC-5 annotation or exercise a separate
  approved annotation. Include the approval for each write in RC-9.
* **RC-8** includes `floor_sha256` as in RC-2 and publication `checks`.
  Positive is `unchanged`. Negative cases are `weaker_probe`, `weaker_corpus`
  and `weaker_structure`.
* **RC-9** contains `records` with unique ID arrays for `intent`, `mint`,
  `approval`, `outcome` and `receipt`. Use exactly the successfully dispatched cohort
  from RC-5 and RC-7, with approvals for the operations that require them.
  Include positive `checks` for detection of each missing or altered record
  type, named `detected_intent` through `detected_receipt`. Separately account
  for legitimate pre-dispatch refusals and all other operations.
* **RC-10** uses the [paired route format](measure-route-latency.md).
  Place the exact reviewed plan in `RC-10.plan`, its measured v2 capture in
  `RC-10.capture`, and the independently reviewed post-run inventory in
  `RC-10.sources`. Keep the inventory's pinned arm or trace files and raw
  monitor records beside it. The capture binds the inventory digest, and
  the checker reconstructs the submitted samples before accepting them. An
  older compact capture remains usable for offline comparison.
  The checker recomputes both p99 measures for
  every condition and checks the [v2 plan budgets](measure-route-latency.md#set-the-route-budgets).
  At least 100 normal-load requests must succeed on the same attempts in
  both arms. The plan must hold one condition for [each dependency of the
  deployed route](measure-route-latency.md#cover-every-dependency) and no other,
  no call may succeed where the route must refuse, and the route must serve
  without any one log replica. The checker retains all errors and refusals.
  Missing budgets or any missed limit block qualification. Confirm the
  independently reviewed plan digest predates sampling and review sample
  sufficiency, workload and budget choices before accepting a result.

## RC-6 drill series

Before collecting a live series, run the [journal capacity preflight](collect-revocation-evidence.md#start-a-series).
The production profile needs 43,200 new commits in one window. The current
`tatarusctl serve` journal holds up to 63,200 records (with 8,000 automated
and 2,000 emergency slots reserved, leaving 53,200 drill slots on an empty
journal), so an empty journal can record one window while a heavily used journal
must be checked first. Retain the existing journal and its kills.

For the selected rolling 30 days, include `profile` set to `production`,
`start_ms` (UTC epoch), `deadline_ns` for the route, `boundary`, `days` and
`renewals_sha256`. The last field pins the canonical `RC-6.renewals` artifact
described in the [collector guide](collect-revocation-evidence.md#export-for-independent-review).
The observation checker refuses a production series without it and verifies
each reported deployment snapshot against the pinned candidate. Existing
production captures without this artifact require recollection; a matching
hash cannot establish the source or independence of the review record.
The final snapshot follows the last drill and matches the accepted cluster
inventory. Each snapshot covers chart default and explicit staged sources,
their Pod mounts, and the stage copy arguments. A changed source requires a
replacement consuming Pod and a distinct review record.
`days` is a list of 30 ordered daily file digests for `RC-6.00` through
`RC-6.29`. Each daily file contains `schema` equal to `tatarus.drill-day.v1`,
`scope` equal to `measured`, the same `candidate`, `rosters` mapping inventory names to arrays
of gateway labels, and `drills` with one row per successive minute. Verify
the roster in force against signed inventory for each drill.

For a [test-environment run](qualify-test-environment-1a.md), set the capture
and observation profiles to `test-environment` before collection. Start on a
UTC minute boundary. Supply one digest in `days` for `RC-6.00` containing
60 consecutive drills. Every gateway must have a connected sample in every
minute. Each gateway's slowest dispatch must be below one second. Exercise
the stale and never-verified cases separately.

Each row gives the durable `commit_ms`, a `roster` name, `last_mint_ns`
and a `gateways` object keyed by every registered gateway. Event times
ending in `_ns` other than the deadline are **signed offsets** from durable
commit. Use null for an observed absence of mint, dispatch or arrival.
Missing telemetry is inconclusive. Never translate it into a null observation.

A `connected` gateway has `state`, `first_deny_ns`, `last_dispatch_ns` and
`last_arrival_ns`. Record the last arrival independently at the backend.
It may precede the final dispatch when that request never arrives. Any
arrival must be no later than the last dispatch plus `deadline_ns`.
The nearest-rank p99 uses every connected pair. Negative or absent last
dispatch contributes zero elapsed time. First denial is reported separately.
RC-6 requires dispatch p99 strictly below one second. Verify synchronized
clocks, post-commit observation duration and any in-flight work externally.

To report the slowest connected gateway for every drill, the checker
requires at least one connected gateway in every minute, even when the
series is omitted from the output. It counts stale and unverified
gateways separately. A minute with no connected gateway leaves the
series incomplete.

For `stale` and `unverified`, include `state`, `age_ms`, and the admitted
counts `writes`, `high_impact`, `delegations`, `new_trees` and `existing_reads`.
All five counts must be zero. A stale node has an age of at least 5,000 ms.
An unverified node has null age. Ordinary fleet samples may be idle.

### Read probes for the five-second boundary

Collect a new `tatarus.drill-boundary.v2` file for either profile. A v1 file
cannot prove the revised rule. The `boundary` object contains these three keys.

- `stale` records the five zero counts above with state `stale` and age 5,000 ms.
- `unverified` records the same counts with state `unverified` and null age.
- `read_probes` maps every gateway label observed in the window to all three
  cases below. For each case record `age_ms` and separate `existing` and `new`
  results for a read on an existing tree and a read starting a new tree.

| Case | age_ms | Required outcome for each tree |
| --- | ---: | --- |
| `control` | 4999 | Every otherwise permitted read succeeded |
| `stale` | 5000 | Every read was refused for `stale_freshness` |
| `unverified` | null | Every read was refused for `stale_freshness` |

Each result contains three integer counts. `attempts` must be positive.
`accepted` and `stale_freshness` account for every attempt in the required
category. Timeouts, generic 503s and unrelated denials do not count. Observe
the decision reason and age at the gateway. Use separate controlled sessions
with valid credentials and the same permitted tool and arguments. Keep
the workload receipts and clock observations for independent review. The
checker verifies the counts and roster, while the reviewer authenticates
the original observations and confirms that the controls were comparable.
