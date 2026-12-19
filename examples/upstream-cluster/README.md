# Upstream cluster baseline

Runs the pinned upstream agentgateway executable on a disposable
[kind](https://kind.sigs.k8s.io/) cluster to establish and verify the
baseline behaviour that TatarusGate wraps. The workflow downloads
agentgateway v1.8.1. This example does not configure SPIRE.

## Prerequisites

| Tool | Purpose |
|------|---------|
| `kind` (linux/amd64) | Creates the disposable cluster |
| Agent Gateway binary (linux/amd64) | The upstream executable under test |
| Docker | Builds and loads container images |
| Python 3 | Drives workloads and collects traces |

Optional:

| Tool | Purpose |
|------|---------|
| OpenTelemetry Collector archive | Collects traces from the gateway |
| Previous gateway binary | Runs a two-version migration test |

## Usage

```bash
# Minimal
bash run.sh /path/to/kind /path/to/agentgateway

# With collector and previous version
bash run.sh /path/to/kind /path/to/agentgateway /path/to/otelcol.tar.gz /path/to/prev-gateway
```

## What it exercises

- Baseline A2A gateway routing without TatarusGate enforcement.
- Workload identity via SPIRE in the kind cluster.
- Trace evidence collection for conformance comparison.
- Two-version migration (when previous binary is supplied).

## Key files

| File | Purpose |
|------|---------|
| `run.sh` | Cluster lifecycle and test orchestration |
| `cluster.yaml` | kind cluster configuration |
| `network.yaml` | Network policy for workload isolation |
| `fixture.py` | Test fixture generation |
| `workloads.py` | Workload deployment and traffic generation |
| `trace_evidence.py` | Trace collection and conformance checks |

## Cleanup

The script creates a cluster named `tatarus-baseline-<random>` and tears it
down on completion. If interrupted:

```bash
kind delete cluster --name tatarus-baseline-<suffix>
```
