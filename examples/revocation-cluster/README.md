# Revocation cluster rehearsal

Spins up a disposable [kind](https://kind.sigs.k8s.io/) cluster with two
workers on a single host and rehearses mTLS certificate revocation across
them.

## Prerequisites

| Tool | Purpose |
|------|---------|
| `kind` (linux/amd64) | Creates the disposable cluster |
| `tatarusctl` | Drives the revocation lifecycle |
| Docker | Builds and loads container images |
| Python 3 | Runs the fixture script (`rehearse.py`) |

The script verifies the `kind` binary digest before use.

## Usage

```bash
bash run.sh /path/to/kind /path/to/tatarusctl /path/to/revocation-fixture
```

The three positional arguments are absolute paths to the `kind` binary, the
`tatarusctl` CLI and the revocation fixture data directory.

## What it exercises

- Certificate revocation propagation across cluster workers.
- Monotonic-clock ordering of revocation events.
- mTLS enforcement after revocation.

## Cleanup

The script creates a temporary cluster named `tatarus-revocation-<random>`.
On success it tears the cluster down automatically. If the script is
interrupted, delete the cluster manually:

```bash
kind delete cluster --name tatarus-revocation-<suffix>
```
