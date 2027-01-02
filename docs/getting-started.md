# Getting started

**Pre-Release 1a** supports local source builds and three Linux amd64 distributions, which are unsigned unless a signing workflow signed them ([check a signature](how-to/verify-pre-release-1a.md)). Choose one of the checks below. Each runs independently from the repository root. The [release contract](release-contract.md) describes what still needs to be demonstrated on a deployment.

| Goal | What you need |
| --- | --- |
| [Read through the gateway with an unmodified MCP client](../README.md#quick-start) | Linux x86-64, the pinned Rust toolchain, Python 3.12+ with `venv`, curl and the pinned stock Envoy binary |
| [Run a read-only call and revoke it](#python-reference-gateway) | Unix, Python 3.12 with `venv` and SQLite, OpenSSL and access to the [pinned wheels](../reference/requirements.txt) |
| [Exercise the Rust CLI](#rust-cli-and-local-drill) | Unix, Python 3.12+, a C compiler and [Rust 1.100.0](../rust-toolchain.toml) via rustup |
| [Run the isolated pilot](#isolated-docker-pilot) | Linux x86-64, Docker, Python 3.12, curl and Rust build tools |
| [Test a read and a reversible write](#stock-envoy-pilot) | Linux x86-64, Rust build tools and the pinned stock Envoy binary |
| [Build the binary archive, Debian package, single OCI image and chart](how-to/build-pre-release-1a.md) | Linux amd64, Docker, Helm 3, Debian packaging tools and pinned Rust. [Reference hashes](engineering-results/fb040fe.md) apply to `fb040fe` only. |
| [Install the per-service images and chart](how-to/install-pre-release-1a.md) | A matching set of service images and Helm values. For the disposable rehearsal, use a dedicated Linux amd64 machine with Docker, Python 3.12 and the documented tools. |
| [Run a commissioned read](../deploy/rehearsal/commission/README.md) | A matching [commissioned bundle](../deploy/distribution/README.md), Docker with Buildx, Helm 4.3.3, kind, kubectl, Rust and Python. Use disposable test identities. |
| [Check all ten contract claims locally](how-to/check-engineering-claims.md) | Pinned Envoy, Rust, Python and traceability dependencies |
| [Run the Go checks](#go-verification-and-reconciliation) | Go 1.26.12+ with cgo and a C compiler for the race detector |

```bash
git clone https://github.com/aisecnomad/Nexus-TatarusGate.git
cd Nexus-TatarusGate
```

## Python reference gateway

```bash
python3.12 -I reference/demo.py
```

The demo installs hash-locked wheels in a temporary environment and starts a gateway and backend on loopback. A successful run prints three `PASS` lines.

1. The gateway checks the caller, Cedar policy and tool definition. The `catalog_lookup` call returns `Model Context Protocol` (HTTP 200).
2. The gateway refuses the same transaction after revocation (HTTP 401).
3. The drill verifies seven signed records and removes the temporary keys and state.

This demo uses one tenant and a single read-only tool. Follow the [manual walkthrough](../reference/README.md#run-the-gateway) to keep the receipts or inspect individual responses.

## Rust CLI and local drill

Build the CLI before starting the drill. The first build downloads the pinned toolchain and dependencies.

```bash
cargo build --locked -p tatarusctl
ctl="${CARGO_TARGET_DIR:-target}/debug/tatarusctl"
"$ctl" --help
python3 -B examples/local_drill.py "$ctl"
```

The drill uses disposable keys and Unix sockets. It deliberately interrupts the revocation service, so you may see connection errors during recovery. Check for exit code zero and the final line `Push-only service, rollback refusal, restart replay, and receipt verification passed.`

To measure the time from a local journal commit to a watcher’s first denial, run a single round.

```bash
python3 -B examples/revocation_latency.py "${CARGO_TARGET_DIR:-target}/debug/tatarusctl" --rounds 1
```

Check for `"outcome": "denied"` for both watchers. A single round leaves `meets_sustained_local_target` false because that measure needs 30 days of samples. See [Phase 0](phase-0.md#measure-durable-commit-to-denial) for the measurement limits.

To install the tools privately on Linux x86-64, [build an unsigned evaluation bundle](how-to/install-evaluation-bundle.md) from a clean checkout.

## Isolated Docker pilot

Use a clean checkout on Linux x86-64 with the pinned Rust toolchain, a C compiler and a local Docker daemon on `/var/run/docker.sock`. The following command builds the integration harness and downloads the pinned Envoy executable. Docker fetches its pinned image on the first run. The command checks the Envoy digest before starting the pilot.

```bash
out="$(mktemp -d)"
python3 -I -B tools/ci/isolated_pilot.py "$out/pilot.json"
python3 -m json.tool "$out/pilot.json"
```

To reuse a downloaded executable, add `--envoy /absolute/path/to/envoy-linux-amd64` to the pilot command. Choose a new output file outside the checkout for each run. A successful run prints the report digest and records the three test names, source and binary identities and [read timings](how-to/measure-read-pilot.md). CI retains the same JSON in the `envoy-wire-server` artifact.

The non-root container has a read-only root filesystem, no external network and no Linux capabilities. It mounts only two input files in a read-only directory. A temporary filesystem holds the Envoy copy, test identities, write-ahead logs and backend snapshots. The tests reopen the store to check the write and its retraction. Docker removes all that state when the run ends.

These tests share one user and one host. They cannot establish separate workload isolation, survival of host failure or representative cluster latency. The [release contract](release-contract.md) keeps those checks separate.

## Stock Envoy pilot

The Rust integration tests use stock Envoy on loopback, ephemeral identities, local log replicas and a file-backed record store over a Unix socket. The write test embeds the processor so it can stage the signed task and approval. The standalone processor cannot stage them.

On Linux x86-64, obtain the exact binary listed in the [Envoy workflow](../.github/workflows/envoy-wire-server.yml) under “Download the pinned Envoy release”. Set `TATARUS_ENVOY_BIN` to its absolute path. The tests check the binary against the [pinned SHA-256](../examples/envoy-baseline/main.go) before starting a private copy. Select both tests explicitly because the default workspace run skips them.

```bash
export TATARUS_ENVOY_BIN=/absolute/path/to/envoy-linux-amd64
cargo test --locked -p tatarus-extproc-server --test token_exchange -- --exact --ignored \
  live::one_read_through_stock_envoy_then_no_dispatch_without_quorum_or_exchange \
  approved::an_approved_write_through_stock_envoy_commits_once
```

Check for **2 passed**. The first test reads a record and verifies that dispatch stops when log quorum or token exchange is unavailable. The second commits one approved annotation and verifies that a repeat cannot add a second note.

See the [pilot guide](how-to/qualify-the-read-pilot.md) for all expected observations. You can also [measure loopback reads](how-to/measure-read-pilot.md) with and without an inventory outage. [Release qualification](how-to/qualify-release-1a.md) requires separate deployment checks.

## Go verification and reconciliation

```bash
go -C controller test -race -count=1 ./...
go -C contracts/jcs/go test -count=1 ./...
```

The first command tests the [Go libraries](../controller/README.md) for signatures, receipts, canonical JSON and control-plane reconciliation. The second checks a separate canonical JSON implementation against the shared contract fixtures. Neither command starts a Kubernetes controller. For the complete Rust workspace and the other test suites, see [Contributing](../CONTRIBUTING.md#running-tests).

## Local CLI commands

Run `cargo run --locked -p tatarusctl -- --help` for the full list of commands.

| Command | Purpose |
|---------|---------|
| `init-key`, `init-journal`, `repair-journal` | Generate Ed25519 keys; initialize or repair a checksummed revocation journal |
| `serve`, `kill`, `watch`, `revocation-checkpoint` | Run a local revocation authority, submit tenant-scoped kills, watch push/pull feeds, export signed checkpoints |
| [`reconcile-wal`](how-to/reconcile-replicas.md) | Reconcile a bounded WAL interval and verify checkpoints |
| [`export-wal`](how-to/reconcile-replicas.md#list-the-verified-records) | Read every WAL replica and list the records that verify; signs nothing and writes to no replica |
| `receipt-append`, `receipt-verify` | Append decision receipts to a local spool and verify signatures/chain heads against pinned keys |
| `policy verify`, `policy rollback-propose`, `policy rollback-cosign`, `policy rollback` | Verify DSSE-signed Cedar policy bundles against pinned trust roots and `VersionGuard` state; re-sign two-signer rollbacks, each signer on their own host with their own key (`rollback` needs both keys on one host and is for rehearsal) |

---

## Planned Kubernetes workflow **[future]**

The proposed chart repository, CRDs and commands below remain design targets. See the [deployment guide](deployment.md) for the three engineering charts and their installation requirements. The example model route is outside the scope of Release 1a, which targets buffered MCP `tools/call` on stock Envoy. Local policy verification is available for existing signed bundles.

<details>
<summary>Explore the proposed cluster configuration, policy example and rollout plan</summary>

### Cluster prerequisites **[future]**

| Dependency | Version | Purpose |
|-----------|---------|---------|
| Kubernetes | `1.28+` | Runtime platform (with verified default-deny CNI) |
| SPIRE | `1.16+` | Workload identity (SPIFFE SVIDs bound to image digests) |
| Key manager | PKCS#11 HSM. Cloud KMS adapters are not implemented. | Root key custody |
| PostgreSQL | `17+` | Registry, delegation records, cumulative limits, audit index |
| Valkey | `8+` | Separate instances for security state and volatile caches |
| Cedar CLI | Latest | Local Cedar syntax and type checks |
| Helm | `3.14+` | Cluster chart installation |
| `tatarusctl` | Matching release | Cluster operations, policy verification, evidence export |

> **Warning: Evaluation key custody.** For non-production evaluation only, a software key store can replace the HSM. It reports `Evaluation` custody, causing high-impact routes to fail closed by design ([D9](kernel/deviations.md)).

---

### Step 1: Deploy the foundation **[future]**

Wait for this repository's official releases to publish the chart URL. Do not install charts from third-party repositories.

```bash
# [future] — official chart URL will be announced in GitHub Releases
helm repo add tatarusgate <chart-repository-url>
helm repo update

helm install tatarusgate tatarusgate/tatarusgate \
  --namespace tatarusgate-system \
  --create-namespace \
  --values values.yaml
```

This example shows the proposed `values.yaml` schema for three replicas. The
Token Service process accepts a software `key_store` or a `pkcs11` token.
Cloud KMS providers are not implemented. A software PKCS#11 slot reports
evaluation custody.

```yaml
enforcement:
  mode: gateway            # gateway | sidecar | standalone
  replicas: 3              # one per availability zone

engine:
  policy:
    bundlePath: /etc/tatarusgate/policy/bundle.tar.gz

keyManager:
  provider: pkcs11         # software key_store | pkcs11; cloud KMS is not built
  module: /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
  tokenLabel: tatarus
  pinFile: /etc/tatarusgate/hsm.pin

revocation:
  replicas: 3              # across zones, on reserved capacity

tokenService:
  replicas: 3
  database:
    host: postgres.tatarusgate-system.svc
    name: tatarusgate
```

Verify **[future]**:

```bash
kubectl get pods -n tatarusgate-system
tatarusctl health --namespace tatarusgate-system
```

---

### Step 2: Configure workload and user identity **[future]**

Register the enforcement point with SPIRE so it receives a short-lived mTLS SVID:

```bash
spire-server entry create \
  -spiffeID spiffe://example.org/tatarusgate/gateway \
  -parentID spiffe://example.org/nodes/k8s \
  -selector k8s:ns:tatarusgate-system \
  -selector k8s:sa:tatarusgate-gateway
```

Connect your enterprise IdP (Entra ID, Okta, Keycloak) with a dedicated TatarusGate audience:

```yaml
auth:
  issuer: https://login.microsoftonline.com/{tenant}/v2.0
  audience: api://tatarusgate
  # Optional, recommended: receive IdP session-revocation events
  sessionRevocationEndpoint: /v1/revocations/idp-events
```

User bearer tokens terminate at the first enforcement point and are never forwarded to downstream agents or tools.

---

### Step 3: Author and verify a Cedar policy

Policy bundles have two layers: a forbid-only **platform floor** (two platform signers; cannot be relaxed) and namespace-scoped **team policies**.

Save the following team bundle for namespace `demo` (see [Policy Guide](policy-guide.md#the-tatarusgate-policy-model) for the full 28-attribute schema). An approval rule is a `forbid` annotated with `@effect("require_approval")`. A tool with no recorded class counts as belonging to every high-impact class.

```cedar
// Team bundle, namespace demo.
// Allow the assistant agent to call read-only tools.
@id("assistant-read-only")
permit (
    principal == Tatarus::Agent::"spiffe://prod.example/ns/demo/sa/assistant",
    action == Tatarus::Action::"tools/call",
    resource
)
when { resource.effect == "read_only" };

// Hold every financial transaction for approval by the finance leads on duty.
@id("financial-needs-approval")
@effect("require_approval")
@approvers("group:finance-leads")
@rota("finance-oncall")
forbid (
    principal,
    action == Tatarus::Action::"tools/call",
    resource
)
when { resource.classes.contains("financial_transaction") }
unless { context.approved_rules.contains("demo::financial-needs-approval") };
```

#### Verify today vs. build/apply **[future]**

```bash
# Optional syntax/type check (stock `cedar validate` does NOT enforce TatarusGate's
# fail-closed lint rules, annotation semantics, DSSE signatures, or VersionGuard state;
# always verify signed bundles with `tatarusctl policy verify`)
cedar validate --schema tatarusgate-schema.cedarschema --policies team-policy.cedar

# WORKS TODAY: Verify a signed DSSE policy bundle against pinned trust roots.
# Reads an existing VersionGuard file without mutating it; pass
# --advance-version-state to initialize or advance the guard after verification.
tatarusctl policy verify \
  --trust-roots trust-roots.json \
  --trust-roots-digest "sha256:<64-hex-digest>" \
  --bundle bundle.json \
  --version-state version-guard.json \
  --read-only-version-state

# [future] Build and sign with a hardware-backed KMS/HSM key
tatarusctl policy build \
  --policies team-policy.cedar \
  --signer-uri "awskms:///arn:aws:kms:us-east-1:123456789012:key/example" \
  --output bundle.tar.gz

# [future] Apply after two distinct policy signers have signed the bundle
tatarusctl policy apply bundle.tar.gz --namespace my-team
```

New bundles shadow-evaluate beside the live bundle before cutover.

---

### Step 4: Register an agent via signed AgentBOM **[future]**

An AgentBOM (CycloneDX 1.7 JSON in a DSSE envelope) states build facts and requests capabilities — it grants nothing until security reviewers sign the grant.

```bash
# [future] Generate and sign an AgentBOM in CI (use KMS/OIDC signer in production)
nexus-symbiote scan \
  --manifest agent-manifest.yaml \
  --sign-with ci-key.pem \
  --output agentbom.json

# [future] Submit to the Registry (library implemented in `tatarus-registry`)
tatarusctl registry submit agentbom.json --namespace my-team

# [future] Grant trust tier, autonomy level, and action classes (two reviewers for high-impact).
# Action classes: code_execution, financial_transaction, production_filesystem,
# production_database, external_sink, internal_record. (read_only/additive/destructive are effects.)
tatarusctl registry approve assistant-v1 \
  --trust-tier 1 \
  --autonomy-level L3 \
  --action-classes internal_record \
  --sign-with reviewer1.pem
```

The controller verifies signatures, checks that the image digest matches the SPIRE selector, and pins every tool definition by `rfc8785-jcs-v2` digest.

---

### Step 5: Route traffic **[future]**

Attach a Kubernetes Gateway API `HTTPRoute` and a proposed `RoutePolicy`:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: assistant-to-model
  namespace: my-team
spec:
  parentRefs:
    - name: tatarusgate
      namespace: tatarusgate-system
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /v1/chat/completions
      backendRefs:
        - name: model-provider
          port: 443
---
# The API group is not decided. This placeholder does not claim a project domain.
# RoutePolicy and its field names are proposed: the specification defines what
# a route may set, not this resource.
apiVersion: tatarus.example/v1alpha1
kind: RoutePolicy
metadata:
  name: assistant-to-model-policy
  namespace: my-team
spec:
  targetRef:
    name: assistant-to-model
  inspection:
    routerMode: deep_on_risk
  delegation:
    maxHops: 2
```

**Three invariants routes cannot override:**

- **Data zones come from origin, never routes:** The zone comes from the input's origin, and a source with no valid grant in the Registry is Zone 3 ([Data Zones](architecture.md#data-zones)).
- **State isolation lives in signed Registry entries, not routes:** Each agent and MCP server declares `stateIsolation` (`per_txn_pod`, `single_user`, `per_request`, or `shared_mutable`), signed by two reviewers; omission defaults to `shared_mutable`.
- **Fast-path screening cannot be switched off:** On this model route, a late or absent fast path returns `503`. That handling is not built yet; `tatarus-inspection` implements fast-path detectors and handles deep-path outages.

---

### Step 6: Inspect receipts and run kill drills **[future]**

Use the [local drill](#rust-cli-and-local-drill) to try revocation and receipt verification today.

```bash
# [future] Inspect recent receipts and explain a decision trace
tatarusctl receipts list --namespace my-team --last 10
tatarusctl explain --trace-id abc123def456

# [future] Measure kill-switch propagation (target: < 1 s p99 in-cluster)
tatarusctl drill kill --namespace my-team
```

---

## Proposed adoption path **[future]**

These suggestions cover the wider roadmap. The [Release 1a contract](release-contract.md) defines which checks must pass on the deployed route before release.

Inventory agents and their tool calls before setting allowlists. Start with a single read-only route. Check its policy decisions, network isolation, revocation and receipts before adding writes.

Use a separate workload identity for each agent. Replace long-lived static API keys with short-lived credentials from a vault. The target architecture uses SPIFFE/SPIRE workload certificates bound to AgentBOM image digests and RFC 8693 token exchange for user delegation.

| Stage | Scope enabled | Exit criteria to advance |
|-------|---------------|--------------------------|
| **1. Read-only route** | One first-party read-only route, one data plane, one IdP, one processing domain | Acceptance tests pass in your cluster, kill drill meets budget, 100% receipt reconciliation |
| **2. Additive writes** | Writes to `internal_record` targets | 2 weeks with zero unexplained reconciliation mismatches and zero unresolved unknown outcomes |
| **3. High-impact with approval** | Approval-gated routes added one at a time | 4-week soak, phishing drill completed for every approver group, every runbook executed once |
| **4. Partner routes & advisory modes** | Partner A2A/MCP, hosted tools, managed memory, hooks/middleware | Qualified individually; security owner accepts residual risk in writing |

> **Warning: Regulated / MNPI workloads.** Do not move past Stage 1 before Release 2 delivers MNPI information barriers and the processing-domain matrix.

---

## Key configuration reference **[future]**

| Field | Location | Default | Security impact / validation |
|-------|----------|---------|------------------------------|
| `enforcement.mode` | `values.yaml` | `gateway` | `gateway`, `sidecar`, or `standalone`; determines whether PEP sits at network boundary |
| `engine.policy.bundlePath` | `values.yaml` | Required | Path to DSSE-signed Cedar policy bundle (verified on load; older versions rejected) |
| `keyManager.provider` | `values.yaml` | Required | `pkcs11` or the software evaluation store; cloud KMS is not built. Evaluation custody refuses high-impact routes |
| `auth.issuer` | `values.yaml` | Required | OIDC issuer URL for edge user authentication |
| `spec.inspection.routerMode` (proposed) | `RoutePolicy` CRD | `deep_on_risk` | `deep_on_risk`, `deep_always`, or `fast_only`. Routes with `code_execution` or `financial_transaction` cannot be set to `fast_only` |
| `spec.inspection.deepPath` (proposed) | `RoutePolicy` CRD | `hold` | `inline` or `hold`. High-impact calls always use `hold`, even on an `inline` route |
| `spec.inspection.fastPathOnMiss` | `RoutePolicy` CRD | `503` (fail closed) | Optional `pass_tainted` allows uninspected content on a clean tree and sets `untrusted_content` + `sensitive_data`. High-impact actions, external egress, model routes, memory writes, tier 2–3 destinations, and MNPI routes always return `503` on a miss |
| `spec.delegation.maxHops` (proposed) | `RoutePolicy` CRD | `2` | Hop budget for agents and agentic tool servers; platform ceiling `3` |
| `stateIsolation` | Registry entry | `shared_mutable` | Required per agent/MCP server; two reviewers sign `per_txn_pod`, `single_user`, `per_request`, or `shared_mutable` |

---

</details>

[Architecture](architecture.md) · [Policy Guide](policy-guide.md) · [Deployment Guide](deployment.md) · [Release 1a Contract](release-contract.md)
