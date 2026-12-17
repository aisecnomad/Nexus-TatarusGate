# Recover an acknowledged note after backend replacement

This exercise runs the shipped `tatarus-connector backend` twice with the same volume. A private fixture reads a record, appends one note over the backend's authenticated Unix socket, and reads its operation from the resource journal. The first instance stops. The replacement opens the store without a seed and reads the note and journal before retrying the exact write. The check requires the original note ID, a replay acknowledgement, one note in total, and identical record and journal digests.

The probe runs as the backend UID with a new owner-only credential and socket on each start. It supplies synthetic operation fields at the trusted connector-to-backend interface and sets a five-minute deadline. The result measures single-writer storage recovery after orderly replacement. The [release contract](../../docs/release-contract.md) tracks upstream approval, network isolation, gateway crash recovery and independent reconciliation.

## Run on disposable Kubernetes

For a cluster that stays available on your own Linux host between exercises,
use the [retained cluster setup](host/README.md). The rehearsal below removes
only the namespace it creates. Keep the cluster running for subsequent exercises.

Use a Linux binary built for the container architecture and a compatible glibc. The runner needs Python 3.11+, Docker, kind, kubectl, and a disposable local kind cluster with a default storage class. It accepts a loopback Kubernetes API endpoint and the context `kind-tatarus-review` or `kind-tatarus-review-<numeric run ID>-<attempt>`.

```sh
cargo build --locked -p tatarus-connector --bin tatarus-connector
python3 -I deploy/rehearsal/backend_restart.py \
  --binary "${CARGO_TARGET_DIR:-target}/debug/tatarus-connector" \
  --kind "$(command -v kind)" --kubeconfig "$KUBECONFIG" --context kind-tatarus-review
```

The runner loads a local image into kind and creates a fresh namespace with restricted Pod Security admission. Two successive nonroot pods use the same bound ReadWriteOnce claim. Only the backend mounts the claim. Its socket and credential live on a memory-backed volume. There is no Service or mounted service account token. The runner removes its namespace and local image tag on exit. Delete the disposable cluster to release its node image cache.

## Run with Docker

```sh
python3 -I deploy/rehearsal/backend_restart.py \
  --binary "${CARGO_TARGET_DIR:-target}/debug/tatarus-connector" --docker
```

Docker uses a private volume, two containers with networking disabled, and a read-only root filesystem. The runner removes both containers, the volume and its image tag. A successful run prints JSON with the binary digest, environment, two instance IDs, record and journal digests, note counts and replay results. The Kubernetes report also identifies the namespace, claim and bound volume.
