# Migrate the retired per-service rehearsal

The old `charts/tatarusgate` chart has been removed. The two legacy runners
stop before deployment. Keep their guards in place while verifying historical
results. Do not run the old Secret installer or copy its `values.json` into
the current chart. The Service names, keys, bootstrap controls and image
layout have changed.

Use the [commissioned read rehearsal](../../deploy/rehearsal/commission/README.md)
with the unified five-binary image. The [installation guide](../../docs/how-to/install-pre-release-1a.md#run-the-downloaded-candidate-in-a-disposable-cluster)
walks through selecting the right Actions artifact and matching source revision.
For a source build, use [the distribution builder](../../deploy/distribution/README.md).

| Previous input or observation | Current equivalent |
| --- | --- |
| Separate service images and `chart_fixture` | Unified OCI image and `commission_fixture` from one revision |
| Deployment state initialized by Jobs | Time-bounded backend and revocation initialization with retained PVCs |
| Synthetic Pod IDs | Observed UIDs for eight workloads, the smoke client and the audit reader |
| Per-service cluster summary | `commissioned-read.json` for the seeded read, the Calico checks and the audit reader's listing of that read's records |
| Store persistence | The separate [backend replacement rehearsal](../../deploy/rehearsal/README.md) |

The retired per-service container run and its read, refusal and restart
observations remain [historical evidence](../../docs/how-to/pre-release-1a-claims.md).
The commissioned read does not establish the same refusal or recovery cases.
Neither exercise demonstrates an approved write or closes a deployment claim.
