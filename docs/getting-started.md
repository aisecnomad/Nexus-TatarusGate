# Getting Started

> TatarusGate is in active pre-Release 1a development. This guide describes the target onboarding experience as of Release 1a. Steps marked **[future]** are not yet available as packaged Helm charts or `tatarusctl` cluster subcommands.
>
> **What runs today on `main`:** Build and test all 40 Rust crates (`cargo test --workspace --locked`), test the Go off-path controller (`(cd controller && go test -race ./...)`), run the local revocation authority/watcher drills (`python3 examples/local_drill.py` — see [Phase 0 Foundations](phase-0.md#run-the-local-drill)), and run existing `tatarusctl` subcommands (`init-key`, `init-journal`, `repair-journal`, `serve`, `kill`, `watch`, `revocation-checkpoint`, `receipt-append`, `receipt-verify`, `policy rollback`, `policy verify`).

## Prerequisites

| Dependency | Version | Purpose |
|-----------|---------|---------|
| Kubernetes | 1.28+ | Runtime platform |
| SPIRE | 1.16+ | Workload identity (SPIFFE SVIDs) |
| Key manager | FIPS 140-3 Level 3 (AWS KMS, Azure Key Vault Managed HSM, Cloud KMS HSM, or on-premises HSM) | Root key custody |
| Cedar CLI | Latest | Policy authoring and local validation |
| `tatarusctl` | Matches your release | Cluster management, diagnostics, evidence export |
| PostgreSQL | 17+ | Registry, delegation records, audit index |
| Valkey | 8+ | Security state, rate counters, caches |
| Helm | 3.14+ | Installation |

For evaluation only, a software key store can replace the HSM. It is labelled non-production, and the platform refuses high-impact routes on it.

## Step 1: Deploy the Foundation **[future]**

Install the enforcement point and Engine. The Helm chart deploys both in a single release.

```bash
# No Helm chart has been published yet. When one is, its repository URL will be
# announced in this repository's releases. Do not add a chart repository from any other source.
helm repo add tatarusgate <chart-repository-url>  # [future]
helm repo update  # [future]

# Install with a minimal values file [future]
helm install tatarusgate tatarusgate/tatarusgate \
  --namespace tatarusgate-system \
  --create-namespace \
  --values values.yaml
```

A minimal `values.yaml`:

```yaml
enforcement:
  mode: gateway            # gateway | sidecar | standalone
  replicas: 3              # one per availability zone

engine:
  policy:
    bundlePath: /etc/tatarusgate/policy/bundle.tar.gz

keyManager:
  provider: aws-kms        # aws-kms | azure-keyvault | gcp-kms | pkcs11
  keyArn: arn:aws:kms:us-east-1:123456789:key/example

revocation:
  replicas: 3              # across zones, on reserved capacity

tokenService:
  replicas: 3
  database:
    host: postgres.tatarusgate-system.svc
    name: tatarusgate
```

Verify the deployment **[future — `tatarusctl health` not yet implemented]**:

```bash
kubectl get pods -n tatarusgate-system
tatarusctl health --namespace tatarusgate-system
```

## Step 2: Configure Identity **[future]**

### Register the enforcement point with SPIRE

```bash
# Create a SPIRE registration for the gateway [future]
spire-server entry create \
  -spiffeID spiffe://example.org/tatarusgate/gateway \
  -parentID spiffe://example.org/nodes/k8s \
  -selector k8s:ns:tatarusgate-system \
  -selector k8s:sa:tatarusgate-gateway
```

### Connect your identity provider

TatarusGate acts as an OAuth 2.1 resource server. Configure your IdP (Entra, Okta, Keycloak) to issue tokens with an audience claim for TatarusGate.

```yaml
# In values.yaml
auth:
  issuer: https://login.microsoftonline.com/{tenant}/v2.0
  audience: api://tatarusgate
  # Session revocation endpoint (optional, recommended)
  sessionRevocationEndpoint: /v1/revocations/idp-events
```

The gateway validates user tokens at the edge and exchanges them for scoped delegation tokens internally. User bearer tokens never travel past the first enforcement point.

## Step 3: Write Your First Policy

TatarusGate uses [Cedar](https://www.cedarpolicy.com/) for policy. A policy bundle has two layers:

1. **Platform floor** — forbid-only rules signed by two platform signers. These cannot be overridden.
2. **Team policy** — permit and forbid rules scoped to a namespace.

### A simple team policy

The example below is one team bundle, loaded under the namespace `demo`. Its names are those of the policy schema in the [Policy Guide](policy-guide.md#the-tatarusgate-policy-model). A rule that needs approval is a `forbid` annotated `@effect("require_approval")`. A restricting rule applies when a fact is missing: a tool with no recorded class is in every high-impact class, so the second rule holds it.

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

### Deploy the policy **[future — `policy build`/`apply` planned; `policy verify` & `policy rollback` are implemented today]**

```bash
# Validate Cedar syntax/types locally (note: stock `cedar validate` does NOT run
# TatarusGate's fail-closed `tatarus-policy`/`tatarus-pap` checks such as unscoped
# permit refusal, annotation semantics, DSSE signatures, or VersionGuard state;
# verify signed bundles with `tatarusctl policy verify`)
cedar validate --schema tatarusgate-schema.cedarschema --policies team-policy.cedar

# Verify a signed DSSE policy bundle against pinned trust roots.
# Verification reads an existing guard by default. To initialize the guard or
# advance it after verification, replace --read-only-version-state with
# --advance-version-state.
tatarusctl policy verify \
  --trust-roots trust-roots.json \
  --trust-roots-digest "sha256:<64-hex-digest>" \
  --bundle bundle.json \
  --version-state version-guard.json \
  --read-only-version-state

# Build and sign a bundle with a hardware-backed KMS/HSM key (never store raw PEM
# signing keys on developer laptops or CI runners in production) [future]
tatarusctl policy build \
  --policies team-policy.cedar \
  --signer-uri "awskms:///arn:aws:kms:us-east-1:123456789012:key/example" \
  --output bundle.tar.gz

# Apply (requires a second hardware-backed signature for platform-floor changes) [future]
tatarusctl policy apply bundle.tar.gz --namespace my-team
```

Policy changes deploy through shadow evaluation first: the new bundle evaluates alongside the live one, and differences are logged before the switch. See the [Policy Guide](policy-guide.md) for the full Cedar schema, action classes, and typed values.

## Step 4: Register Your First Agent **[future]**

### Create an AgentBOM **[future]**

An AgentBOM declares what an agent is — its tools, models, prompts, egress domains, and requested trust tier. It is a CycloneDX 1.7 JSON document inside a signed DSSE envelope.

```bash
# Generate an AgentBOM from your agent's manifest [future]
nexus-symbiote scan \
  --manifest agent-manifest.yaml \
  --sign-with ci-key.pem \
  --output agentbom.json
```

### Register with the gateway **[future — `tatarusctl registry` CLI planned; library implemented in `tatarus-registry`]**

```bash
# Submit the AgentBOM for review [future]
tatarusctl registry submit agentbom.json --namespace my-team

# A security reviewer grants trust tier, autonomy level, and action classes [future]
# (requires two reviewers for high-impact grants). Action classes are
# code_execution, financial_transaction, production_filesystem,
# production_database, external_sink and internal_record; read-only, additive
# and destructive are a tool's effect, not classes.
tatarusctl registry approve assistant-v1 \
  --trust-tier 1 \
  --autonomy-level L3 \
  --action-classes internal_record \
  --sign-with reviewer1.pem
```

The controller verifies the AgentBOM signature, checks that the image digest matches the SPIRE registration, and pins every tool definition by its `rfc8785-jcs-v2` hash.

## Step 5: Route Traffic Through TatarusGate **[future]**

### Configure a Gateway API route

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

A route policy does not set data zones. The zone of each input comes from its source, never from the route, and a source with no valid grant in the Registry is Zone 3. See [Data Zones](architecture.md#data-zones).

A route policy does not set state isolation either. Each agent and MCP server declares `stateIsolation` in its Registry entry, which two reviewers sign with the entry's grants, and an entry without it is treated as `shared_mutable`.

A route policy cannot turn the fast path off. As specified, the fast path screens every inspected message, and on a model route such as this one a late or absent fast path gives 503 (specification, *When a dependency is down*). That handling is not built yet: `tatarus-inspection` implements the fast-path detectors and the deep path's outage handling, not the fast-path miss.

## Step 6: Verify **[future — use `tatarusctl receipt-verify` and `examples/local_drill.py` today]**

### Check a decision receipt **[future]**

```bash
# List recent receipts [future]
tatarusctl receipts list --namespace my-team --last 10

# Explain a specific trace [future]
tatarusctl explain --trace-id abc123def456
```

The `explain` command joins the trace, the decision receipt, and the policy rule that decided, showing exactly why a call was allowed or denied.

### Run the kill drill **[future — use `python3 examples/revocation_latency.py` today]**

```bash
# Revoke a test identity and measure propagation [future]
tatarusctl drill kill --namespace my-team
```

The drill reports in-cluster kill latency at the 99th percentile. The target is under 1 second.

---

## Adoption Path

Deploy progressively. Each step waits for the one before it.

| Step | What Runs | Move On When |
|------|----------|-------------|
| **1. Read-only route** | One first-party, read-only route on one data plane, with one IdP and one processing domain | Acceptance tests pass in your deployment, kill drill meets its figure, every receipt reconciles |
| **2. Additive writes** | Writes to internal records | Two weeks with no unexplained reconciliation mismatch and no unknown outcome left unresolved |
| **3. High-impact with approval** | Approval-gated actions, routes added one at a time | Four-week soak, approval drill for every approver group, every runbook executed once |
| **4. Partner routes and modes** | Partner routes, hosted tools, memory, cooperative modes | Each qualified individually; security owner accepts residual risk in writing |

A deployment that handles regulated data does not pass Step 1 before Release 2 (MNPI barriers and processing-domain matrix).

## Key Configuration Reference **[future]**

| Field | Location | Description |
|-------|----------|-------------|
| `enforcement.mode` | `values.yaml` | `gateway`, `sidecar`, or `standalone` |
| `engine.policy.bundlePath` | `values.yaml` | Path to the signed Cedar policy bundle |
| `keyManager.provider` | `values.yaml` | `aws-kms`, `azure-keyvault`, `gcp-kms`, `pkcs11` |
| `auth.issuer` | `values.yaml` | OIDC issuer URL for user authentication |
| `spec.inspection.routerMode` (proposed) | `RoutePolicy` CRD | When the deep path runs, in the specification's three router modes as `tatarus_inspection::RouterMode` names them: `deep_on_risk` (the default), `deep_always`, or `fast_only`. A route that carries `code_execution` or `financial_transaction` cannot be set to `fast_only` |
| `spec.inspection.deepPath` (proposed) | `RoutePolicy` CRD | `inline` for a route that is not high-impact, or `hold`, the default on a high-impact route |
| `spec.inspection.fastPathOnMiss` | `RoutePolicy` CRD | Unset or `pass_tainted`. When unset, a late or absent fast path gives 503. With `pass_tainted`, content on a tree not yet tainted passes uninspected and the tree takes the `untrusted_content` and `sensitive_data` flags. High-impact actions, external egress, model routes, memory writes, calls to a trust tier 2 or 3 destination and MNPI-governed routes get 503 whatever this field says |
| `spec.delegation.maxHops` (proposed) | `RoutePolicy` CRD | Hop budget: how many agent callees a tree may pass through. The default is 2 and the ceiling is 3 |
| `stateIsolation` | Registry entry | Not a route setting. Mandatory on every agent and MCP server entry and signed by two reviewers with the entry's grants: `per_txn_pod`, `single_user`, `per_request`, or `shared_mutable`. An entry without it is treated as `shared_mutable` |

---

Next: [Architecture](architecture.md) | [Policy Guide](policy-guide.md) | [Deployment Guide](deployment.md)
