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
   manifests named by `IMAGES`. The diagnostic fixture keeps its own checker
   Pod in the release namespace. Its inventory therefore cannot serve as
   qualification evidence.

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
   until their full path has run. Keep failed runs. The pilot needs OPA and
   the receipt ledger beside the processor, and the
   [cluster record](qualify-release-1a.md#the-cluster-record) refuses those
   containers today ([limit QL-4](../kernel/known-limits.md#release-artifacts-and-qualification)),
   so no claim can count from such a deployment yet.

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

   RC-2, RC-3 and RC-8 can be collected before the write path exists.
   `deploy/rehearsal/commission/collect_rc238.py` verifies the installed floor
   with `tatarusctl policy verify`, drives the permitted call, a team permit
   the floor overrides, and an evaluation error, records one exchange from
   redacted claims and the matching WAL mint, and runs the publication check
   for the unchanged floor and the three weaker candidates. Both policy
   signers sign in that program on one host, so the publication is a
   rehearsal. A kindnet run is a development check and is not evidence.
   `qualify_1a.py --claim` judges one of these claims. Without `--claim` the
   checker still requires all ten captures.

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
