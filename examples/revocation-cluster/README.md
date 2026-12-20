# Revocation cluster rehearsal

This rehearsal revokes a transaction and measures how quickly two readers
observe the signed revocation over mTLS. The readers run on separate workers
in a disposable [kind](https://kind.sigs.k8s.io/) cluster on one host.

## Prerequisites

| Tool | Purpose |
|------|---------|
| `kind` (linux/amd64) | Creates the disposable cluster |
| `tatarusctl` | Drives the revocation lifecycle |
| `revocation_fixture` | Generates disposable certificates and network configuration |
| Docker | Builds and loads container images |
| Python 3 | Runs the fixture script (`rehearse.py`) |

The script verifies the `kind` binary digest before use.

## Usage

From the repository root, build the two executables and pass their paths
after the pinned `kind` binary, as in the [CI drill](../../.github/workflows/revocation-cluster.yml).

```bash
cargo build --locked -p tatarusctl --bin tatarusctl --example revocation_fixture
bash examples/revocation-cluster/run.sh /path/to/kind \
  "${CARGO_TARGET_DIR:-target}/debug/tatarusctl" \
  "${CARGO_TARGET_DIR:-target}/debug/examples/revocation_fixture"
```

## What it exercises

- Both readers must establish a verified journal head before the kill.
- The durable commit must match the signed acknowledgement.
- Each reader must deny the transaction less than a second after that commit,
  measured on the host's monotonic clock.

## Cleanup

The script creates a temporary cluster named `tatarus-revocation-<random>`.
On success it tears the cluster down automatically. If the script is
interrupted, delete the cluster manually:

```bash
kind delete cluster --name tatarus-revocation-<suffix>
```
