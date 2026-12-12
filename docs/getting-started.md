# Getting Started

> **Pre-Release 1a.** Steps marked **[future]** describe planned charts and commands. Today you can run `cargo test --workspace --locked`, `(cd controller && go test -race ./...)`, `python3 examples/local_drill.py`, and `tatarusctl` subcommands (`init-key`, `init-journal`, `repair-journal`, `serve`, `kill`, `watch`, `revocation-checkpoint`, `receipt-append`, `receipt-verify`, `policy rollback`, `policy verify`).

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

## Step 1: Deploy the foundation **[future]**

Wait for this repository to publish the chart URL in a release. Do not add a chart repository from any other source.

```bash
# [future] — chart URL will be announced in this repository's releases
helm repo add tatarusgate <chart-repository-url>
helm repo update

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

Verify **[future]**:

```bash
kubectl get pods -n tatarusgate-system
tatarusctl health --namespace tatarusgate-system
```

## Step 2: Configure identity **[future]**

### Register the enforcement point with SPIRE

```bash
spire-server entry create \
  -spiffeID spiffe://example.org/tatarusgate/gateway \
  -parentID spiffe://example.org/nodes/k8s \
  -selector k8s:ns:tatarusgate-system \
  -selector k8s:sa:tatarusgate-gateway
```

### Connect your identity provider

Configure your IdP (Entra, Okta, Keycloak) to issue tokens with a TatarusGate audience claim:

```yaml
auth:
  issuer: https://login.microsoftonline.com/{tenant}/v2.0
  audience: api://tatarusgate
  # Session revocation endpoint (optional, recommended)
  sessionRevocationEndpoint: /v1/revocations/idp-events
```

User bearer tokens stop at the first enforcement point. The gateway exchanges them for scoped delegation tokens internally.

## Step 3: Write your first policy

[Cedar](https://www.cedarpolicy.com/) policy bundles have two layers:

1. **Platform floor** — forbid-only rules signed by two platform signers. These cannot be overridden.
2. **Team policy** — permit and forbid rules scoped to a namespace.

### A simple team policy

One bundle, namespace `demo`. See the [Policy Guide](policy-guide.md#the-tatarusgate-policy-model) for the full schema. An approval rule is a `forbid` with `@effect("require_approval")`. A tool with no recorded class is in every high-impact class.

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

### Deploy the policy **[future]** (`policy verify` and `policy rollback` work today)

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

# Apply once two distinct policy signers have signed the team or platform bundle [future]
tatarusctl policy apply bundle.tar.gz --namespace my-team
```

New bundles shadow-evaluate alongside the live bundle before switching. See the [Policy Guide](policy-guide.md) for the full schema, action classes, and typed values.

## Step 4: Register your first agent **[future]**

### Create an AgentBOM

An AgentBOM declares what an agent is: tools, models, prompts, egress domains, trust tier. CycloneDX 1.7 JSON inside a signed DSSE envelope.

```bash
# Generate an AgentBOM from your agent's manifest [future]
nexus-symbiote scan \
  --manifest agent-manifest.yaml \
  --sign-with ci-key.pem \
  --output agentbom.json
```

### Register with the gateway **[future]** (library: `tatarus-registry`)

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

The controller verifies the AgentBOM signature, checks that the image digest matches the SPIRE registration, and pins every tool definition by `rfc8785-jcs-v2` hash.

## Step 5: Route traffic **[future]**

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

A route policy cannot turn the fast path off. The specification requires screening for every inspected message. On this model route, a late or absent fast path returns 503. That handling is not built yet. `tatarus-inspection` implements fast-path detectors and handles deep-path outages.

## Step 6: Verify **[future]** (`tatarusctl receipt-verify` and `examples/local_drill.py` work today)

```bash
# List recent receipts [future]
tatarusctl receipts list --namespace my-team --last 10

# Explain a specific trace [future]
tatarusctl explain --trace-id abc123def456
```

### Run the kill drill **[future]** (`python3 examples/revocation_latency.py` works today)

```bash
# Revoke a test identity and measure propagation [future]
tatarusctl drill kill --namespace my-team
```

Target: < 1 s p99 in-cluster.

---

## Adoption path

Deploy progressively:

| Step | What Runs | Move On When |
|------|----------|-------------|
| **1. Read-only route** | One first-party, read-only route on one data plane, with one IdP and one processing domain | Acceptance tests pass in your deployment, kill drill meets its figure, every receipt reconciles |
| **2. Additive writes** | Writes to internal records | Two weeks with no unexplained reconciliation mismatch and no unknown outcome left unresolved |
| **3. High-impact with approval** | Approval-gated actions, routes added one at a time | Four-week soak, approval drill for every approver group, every runbook executed once |
| **4. Partner routes and modes** | Partner routes, hosted tools, memory, cooperative modes | Each qualified individually; security owner accepts residual risk in writing |

Regulated data: do not pass Step 1 before Release 2 (MNPI barriers and processing-domain matrix).

## Key configuration reference **[future]**

| Field | Location | Description |
|-------|----------|-------------|
| `enforcement.mode` | `values.yaml` | `gateway`, `sidecar`, or `standalone` |
| `engine.policy.bundlePath` | `values.yaml` | Path to the signed Cedar policy bundle |
| `keyManager.provider` | `values.yaml` | `aws-kms`, `azure-keyvault`, `gcp-kms`, `pkcs11` |
| `auth.issuer` | `values.yaml` | OIDC issuer URL for user authentication |
| `spec.inspection.routerMode` (proposed) | `RoutePolicy` CRD | `deep_on_risk` (default), `deep_always`, or `fast_only`. Routes with `code_execution` or `financial_transaction` cannot be set to `fast_only` |
| `spec.inspection.deepPath` (proposed) | `RoutePolicy` CRD | `inline` or `hold`. High-impact calls always use `hold`, even on an `inline` route |
| `spec.inspection.fastPathOnMiss` | `RoutePolicy` CRD | A miss returns 503 by default. With `pass_tainted`, uninspected content passes on a clean tree and sets `untrusted_content` and `sensitive_data`. High-impact actions, external egress, model routes, memory writes, tier 2–3 destinations and MNPI routes always get 503 on a miss |
| `spec.delegation.maxHops` (proposed) | `RoutePolicy` CRD | Hop budget for agents and agentic tool servers. Default 2, ceiling 3 |
| `stateIsolation` | Registry entry | Required for each agent and MCP server. Two reviewers sign the selected mode of `per_txn_pod`, `single_user`, `per_request`, or `shared_mutable` (default if absent) |

---

Next: [Architecture](architecture.md) | [Policy Guide](policy-guide.md) | [Deployment Guide](deployment.md)
