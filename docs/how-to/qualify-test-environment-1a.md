# Qualify Pre-Release 1a in the test environment

This is the operator sequence for the named
[test-environment profile](../adr/0035-pre-release-1a-test-environment-qualification.md).
It extends [Check Release 1a observations](qualify-release-1a.md). A result
from this profile is **Shown in a test environment**. It is not shown on
the path and it is not production evidence.

Production qualification still needs separate machines, a 30-day RC-6
series, an independent builder, hardware key custody and two maintainer
signatures.

## What this profile relaxes

| Production requirement | Test-environment rule |
| --- | --- |
| Three separate machines | Three kind nodes on one host. The record still needs three Ready nodes and three WAL replicas on three node names. |
| RC-6 rolling 30 days | 60 consecutive UTC minutes, one durable drill per minute. Sample size is 60 connected pairs per gateway. Nearest-rank p99 is the slowest sample. This does not support the 30-day claim. |
| Independent second builder | A second clean build in another directory, cache and output path under the same administrator. Digest match is still required. |
| RC-10 representative production load | Record the actual rig. Fix the plan and budgets before sampling. Keep the 100-pair floor and a run for each failing dependency. |
| Hardware custody for an approved write | Evaluation custody is accepted only when the process opted in. Production still refuses it. |
| Separate approval-host process | The approval host and Token Service may share the processor process. Tickets stay unserialized. Independent custody is not shown. |

Every falsifying test still runs against the deployed chart. Thresholds
are fixed before measurement.

## Minimum cluster

- Linux amd64 host with Docker, kind v0.33.0, kubectl v1.37.0, Helm v4.3.3
- Three kind nodes, Calico enforcing NetworkPolicy
- Native CPUs. A software-emulated host is a rehearsal only.
- Synchronized clocks within 500 ms
- The commissioned engineering distribution of the candidate commit

kind or loopback runs are rehearsals unless the checker is invoked with
`--profile test-environment` and the captures come from that cluster.

## Review individual policy and delegation results

The [commissioning runner](../../deploy/rehearsal/commission/README.md)
uses the test-environment checker for RC-2 and then RC-3 during distribution
CI. Review the public `policy-review.json` for the exact run and candidate.
The runner writes each measured capture and a machine proposal
(`tatarus.machine-proposal.v1`, `producer` `ci-collector`, `status`
`proposed`). That proposal is not a reviewer index. `qualify_1a.py` accepts
only a file named `RC-2` or `RC-3` with schema `tatarus.release-evidence.v1`
and a passing result. Copying the proposal onto that name fails the checker.

Two maintainers review the capture, the proposal digests, the installed
floor, and the matching cluster, deployment and program identities. After
both accept the same candidate, they write the reviewer index described in
[Check Release 1a observations](qualify-release-1a.md#files-in-proofs).
Keep results for different installations separate. The runner leaves
release authorization false and does not edit `acceptance.json`. The
complete qualification still requires the following procedure.

### Retain a private reviewer copy

CI exercises the private verifier in disposable storage and uploads only
the existing public reports. To retain sources, a local operator runs a
fresh installation using the [commissioning prerequisites](../../deploy/rehearsal/commission/README.md#run-the-three-node-kind-check).
Start at the root of the clean candidate checkout. Independently verify
the distribution and its source commit. Set `DIST` to its absolute path
and `VAULT` to approved encrypted storage outside any checkout and the
distribution. The operator must own the parent directory with mode 0700.
Use a new destination for each attempt. The collector refuses CI and
symlinked paths.

```bash
umask 077
COMMIT=$(git rev-parse HEAD)
DIR="$VAULT/review-$COMMIT"
python3 -I -B deploy/rehearsal/commission/kind_read.py "$DIST" \
  --report "$VAULT/read-$COMMIT.json" --private-review-dir "$DIR"
```

On success, send both maintainers the commit and printed manifest SHA-256
over an authenticated channel separate from the files. Preserve the
sanitized receipt alongside the directory. Treat the entire directory as
private. It contains cluster inventories, Helm settings, transaction and
token identifiers, policy decisions and counterexamples. Never upload it
to GitHub or include it in the distribution. Restrict access and delete
incomplete copies and expired evidence under the test retention policy.
A failed run, a partial directory or a digest taken from the copy itself
cannot establish provenance.

Each maintainer uses a separate owner-only copy (0700 directories, 0600
regular files) and runs this command from the trusted checkout root.
Supply the authenticated commit and digest independently.

```bash
python3 -I -B deploy/rehearsal/commission/claim_private.py "$DIR" \
  --commit "$COMMIT" --manifest-sha256 "$PIN"
```

Check the deployment, distribution and audit digests against the observed
installation and receipt. The verifier reconstructs RC-2 and then RC-3,
checks both `operator-collector` proposals and binds the RC-8 recording
to the same transaction. The WAL listing contains rows verified by the
in-cluster auditor. It carries no signatures. Review the original run,
the auditor's verification and connector conformance separately. A copy
alone cannot establish how a control ran or who controlled the keys.

Keep the verified directory unchanged. In a separate fresh private
`PROOFS` directory, copy `cluster`, `cluster.nodes`, `cluster.pods`,
`RC-2.capture` and `RC-3.capture` byte for byte. Verify the copies against
the authenticated manifest. Only after both maintainers accept RC-2 and
write its index, check that claim. Repeat for RC-3 after its own review.

```bash
python3 -I -B tools/traceability/qualify_1a.py --profile test-environment \
  --commit "$COMMIT" --environment kind-test-environment --proofs "$PROOFS" \
  --deployment "$DIR/deployment.json" --image-inventory "$DIR/distribution.json" \
  --claim RC-2
```

For the [RC-8 replay](#review-the-rc-8-publication-exercise), set `ROOTS`,
`CURRENT` and `CORPUS` to the retained `publication-trust-roots.json`,
`publication-predecessor.dsse` and `publication-corpus.json`. Check their
pins against the authenticated manifest and observed run. Use the verified
packaged CLI's `review` command with `"$DIR/publication-successor.dsse"`.
Privately compare its output with `publication-review.json` during the
three-hour validity window of the rehearsal signers. The Python verifier
checks byte bindings only. Neither check supplies independent custody.
The rehearsal produces no RC-8 capture or reviewer index.

## Interpret the write pilot receipt

After the RC-8 publication exercise, the distribution job runs an
[isolated write pilot](../../deploy/rehearsal/commission/README.md#run-the-isolated-write-pilot)
in a separate Pod on the same cluster. Check that `approved-write-pilot.json`
and `policy-review.json` agree on the candidate and connector. The test
uses the packaged connector and backend, synthetic identities, a simulated
WebAuthn client and in-process WAL transport. It exercises a real commit
to a disposable record store, replay refusal, process recovery and retraction.
After restart, the backend arrival must match the operation, request digest,
transaction, destination and authenticated gateway. Retraction must leave the
original arrival intact. Treat unavailable history as inconclusive. To detect
offline truncation across restarts, retain a trusted head separately.
Keep that receipt separate from deployed claim captures. The commissioned
read service stays read-only. A formal annotation requires the chart route,
the human ceremony and the independent observations below. The chart cannot
complete that write today ([known limit QL-19](../kernel/known-limits.md#release-artifacts-and-qualification)).

## Ordered steps

1. Build the candidate twice from clean checkouts in different directories.
   Compare the five binary digests. Record that both builds ran under the
   same administrator.

   ```sh
   python3 -I -B tools/traceability/build_candidate.py --commit "$COMMIT" --output "$BUILD_A"
   python3 -I -B tools/traceability/build_candidate.py --commit "$COMMIT" --output "$BUILD_B"
   ```

2. Package the unified image and chart from the first build. Import the
   image into every kind node by digest.

   ```sh
   bash deploy/distribution/build.sh "$DIST" "$BUILD_A/candidate"
   IMAGES="$DIST/distribution.json"
   ```

3. Create a three-node kind cluster with Calico. Follow
   [Commission an engineering read fixture](../../deploy/rehearsal/commission/README.md)
   for identities, signed inputs and the chart install. Wait until
   `GET /v1/token/health` returns `revocation_current: true`. A TCP-ready
   Pod can still refuse mints with `stale_freshness`.

   Run every client in a namespace other than the release's, and name that
   namespace in the chart's `client` and `tokenEntry` selectors. Apply
   `$DIST/image-values.yaml` to select the service and Envoy Linux amd64
   manifests named by `IMAGES`. The fixture runs its checker and auditor
   in `commissioned-observers`. The release inventory must contain exactly
   the eight installed workloads.

4. Save the cluster inventory and check it under the test-environment
   profile.

   ```sh
   kubectl get nodes -o json > "$PROOFS/cluster.nodes"
   kubectl get pods --namespace "$NAMESPACE" -o json > "$PROOFS/cluster.pods"
   python3 -I -B tools/traceability/cluster_record.py \
     --profile test-environment \
     --nodes "$PROOFS/cluster.nodes" --pods "$PROOFS/cluster.pods"
   ```

   Then write the [deployment manifest](qualify-release-1a.md#the-deployment-manifest)
   from the same inventory and `IMAGES`. Pass `--profile test-environment`
   to `deployment_manifest.py` and save the result as `DEPLOYMENT`. Every
   container has to run the image that `IMAGES` lists for it, as in production.

5. Save the [cluster record and captures](qualify-release-1a.md#files-in-proofs)
   with `profile` set to `test-environment`. Include the profile in the
   RC-6 observations and in the RC-10 plan before fixing its digest. The
   commissioned fixture runs a read. The write cases require a separate
   approval pilot and a configured test deployment. Leave those claims open
   until their full path has run. Keep failed runs. The
   [cluster record](qualify-release-1a.md#the-cluster-record) can verify OPA
   and receipt-ledger sidecars for a deployment with `securityAdaptersConfig`
   ([QL-4](../kernel/known-limits.md#release-artifacts-and-qualification)).
   The default commissioning floor check still requires a single processor
   container. Retain a separate inventory and verify the mounted floor on the
   actual deployment with both sidecars before claiming that route.

   If the pilot accepts Envoy traffic from a separate Pod, pass
   `--test-environment-approval-listen` and set `--listen` to the specific
   Pod IP and a nonzero port. The wildcard default is refused. Keep the
   embedded Token Service on a distinct loopback socket. Verify that
   NetworkPolicy and authenticated client identities restrict access to Envoy.

   For an approved annotation under evaluation custody, use dedicated
   evaluation roots, replica volumes, reader credentials and checkpoint
   witnesses. Select the same profile independently on each component.

   | Component | Test-only setting |
   | --- | --- |
   | Processor | Pass `--test-environment-evaluation-custody` with `--engineering-approval-pilot`. |
   | Embedded Token Service | Set `test_environment_evaluation_custody` to `true` in the pilot's `tokend.json`. The processor checks that the settings agree. Standalone service startup refuses this option. |
   | Each [WAL replica](run-a-wal-replica.md) | Set `test_environment_evaluation_custody` to `true` in its configuration. |
   | [Auditor](reconcile-replicas.md) | Set `test_environment_evaluation_custody` to `true` in the audit configuration. Check the reported profile and retain the test checkpoint separately. |

   [`tatarusctl export-wal`](reconcile-replicas.md#list-the-verified-records)
   takes the same member in its own configuration. It lists the records
   that verify and names the profile in its listing.

   The flags default to off. The exception covers the WAL records needed
   for the annotation ceremony. It grants no permission to call a tool,
   leaves the platform floor in force and requires evaluation roots.
   Never reuse these credentials, data directories or checkpoints in production.

   Review and sign a separate replica access document for the write pilot.
   The processor needs `task_grant`, `dispatch_intent` and `dispatch_outcome`.
   The Token Service needs `mint_record` and `approval_use`. Check the audit
   grants and the intent feed's writer grants against this document. The
   read fixture alone does not grant permission to record a task grant.

   - RC-1: connector read and annotation succeed; agent and proxy
     positions, with and without a captured credential, produce no backend
     arrival.
   - RC-2: installed floor digest; permitted call; floor denial;
     evaluation error.
   - RC-3: audience, scope, expiry and sender at each hop; the four
     expansion cases refused.
   - RC-4: granted call; outside-task call; benign-advisor override.
   - RC-5: operation, body digest and audience at decision, intent, mint,
     dispatch and backend for the read and the annotation.
   - RC-6 requires [60 consecutive UTC minute drills](collect-revocation-evidence.md)
     per gateway, plus the 5-second stale boundary and the never-verified case.
   - RC-7: no dispatch without intent quorum; caller notified of an
     unrecorded outcome; restart with the same writer and volume; one
     backend effect.
   - RC-8: unchanged publication; weaker probe, corpus and structure
     refused.
   - RC-9: join intent, mint, approval, outcome and receipt; each missing
     or altered record detected.
   - RC-10: matched baseline and gateway arms, normal and each dependency
     failing, with the plan digest fixed before sampling.

6. Run the checker. Discard incomplete output.

   ```sh
   python3 -I -B tools/traceability/qualify_1a.py \
     --profile test-environment \
     --deployment "$DEPLOYMENT" --image-inventory "$IMAGES" --commit "$COMMIT" \
     --environment "$ENVIRONMENT" --proofs "$PROOFS" \
     --include-series
   ```

   The checker reports observations. Record the reviewed results through
   the [acceptance matrix](../traceability/acceptance.md) and report its
   test-environment count. A failed or unexercised claim stays failed or open.

7. For [signed candidate review](review-release-candidate.md), use
   `--profile test-environment` for both review and verification. The tag,
   branch policy and distinct reviewer requirements still apply. Two
   maintainers review the captures independently and sign the review
   record. Production review refuses this profile.

## After merge: first real signing

Do not push a tag or set `TATARUS_BINARY_TAG` until the owner decides to
rehearse signing. The protected jobs stay disabled until then. See
[Verify the Release 1a binary distribution](verify-release-distribution.md#authorize-the-protected-service-jobs).
The owner must provision the `release-1a-signing` environment, the
builder and maintainer public keys, and the request digest. Live signing
has not been run.

## Review the RC-8 publication exercise

Run this after the policy and delegation checks. The workflow exercises
the same mounted predecessor and leaves it installed. It never updates
the release register. The isolated processor flag
`--test-environment-publication-check` records the digests of the two
canonical policy inputs for a single authenticated tool list. Only
`get_record` is visible. The runner joins the observation to the audited
transaction and keeps the transaction identifier out of public reports.
The CLI reconstructs the two public fixture inputs
and verifies both digests before replay. This small corpus covers the
commissioned tool list only.

Use the packaged `tatarusctl` for each step. Each participant independently
checks the same candidate, root pin, signed predecessor and corpus. The
predecessor pin is SHA-256 of the canonical DSSE envelope. The corpus pin
is SHA-256 of the canonical JSON object with `get_record` and
`annotate_record` entries, each containing `input_sha256` and `decision`.
Do not hash a trailing line feed. Verify the predecessor inside the processor
with `policy verify --bundle-digest "$CURRENT_PIN"` in addition to its
usual bundle and root arguments.

```bash
publication=(tatarusctl policy test-publication
  --trust-roots "$ROOTS" --trust-roots-digest "$ROOT_PIN"
  --current "$CURRENT" --current-digest "$CURRENT_PIN"
  --corpus "$CORPUS" --corpus-digest "$CORPUS_PIN")

# The proposer uses only the first signer’s key.
"${publication[@]}" propose --signer-key "$FIRST_KEY" --output proposal.dsse

# Transfer the signed proposal to the second signer, keeping both keys local.
# Run the following on the second host with independently reviewed inputs.
"${publication[@]}" cosign --proposal proposal.dsse --signer-key "$SECOND_KEY" --output successor.dsse

# The verifier needs the inputs and signed successor. No private key is used.
"${publication[@]}" review --successor successor.dsse
```

The command accepts only the installed version 1 evaluation fixture in
`drill.example`. It can sign only the unchanged floor as version 2. Probes
must detect a removed assurance requirement. The recorded finance decision
must detect a finance exemption from the three simultaneous forbids.
Structural subsumption must catch a support-only exemption to gateway mode.
The commands refuse missing witnesses and exceptions. The successor
signatures cover the successor document. Retain the predecessor, reviewed
corpus, pins, counterexamples and signer custody evidence separately.

The automated runner uses two disposable policy signer identities under
one administrator. Only the digests and public review summary survive a
CI run. Both keys stay outside the Pods and the private reviewer copy.
This is a rehearsal under
[QL-11](../kernel/known-limits.md#release-artifacts-and-qualification).
An operator recording RC-8 must retain the signed material and show how
the two signers exercised independent control. No exercise here authorizes
a production publication.
