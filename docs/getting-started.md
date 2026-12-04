# Getting Started

> TatarusGate is in active development. This guide describes the target onboarding experience as of Release 1a. Steps marked **[future]** are not yet available.

## Prerequisites

| Dependency | Version | Purpose |
|-----------|---------|---------|
| Kubernetes | 1.28+ | Runtime platform |
| SPIRE | 1.16+ | Workload identity (SPIFFE SVIDs) |
| Key manager | FIPS 140-3 Level 3 (AWS KMS, Azure Key Vault Managed HSM, Cloud KMS HSM, or on-premises HSM) | Root key custody |
| Cedar CLI | Latest | Policy authoring and local validation |
| `tatarusctl` | Matches your release | Cluster management, diagnostics, evidence export |
| PostgreSQL | 16+ | Registry, delegation records, audit index |
| Valkey | 8+ | Security state, rate counters, caches |
| Helm | 3.14+ | Installation |

For evaluation only, a software key store can replace the HSM. It is labelled non-production, and the platform refuses high-impact routes on it.

## Step 1: Deploy the Foundation

Install the enforcement point and Engine. The Helm chart deploys both in a single release.

```bash
# No Helm chart has been published yet. When one is, its repository URL will be
# announced in this repository's releases. Do not add a chart repository from any other source.
helm repo add tatarusgate <chart-repository-url>
helm repo update

# Install with a minimal values file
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

Verify the deployment:

```bash
kubectl get pods -n tatarusgate-system
tatarusctl health --namespace tatarusgate-system
```

## Step 2: Configure Identity

### Register the enforcement point with SPIRE

```bash
# Create a SPIRE registration for the gateway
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

### Deploy the policy

```bash
# Validate locally
cedar validate --schema tatarusgate-schema.cedarschema --policies team-policy.cedar

# Build and sign a bundle
tatarusctl policy build \
  --policies team-policy.cedar \
  --sign-with key1.pem \
  --output bundle.tar.gz

# Apply (requires a second signature for platform-floor changes)
tatarusctl policy apply bundle.tar.gz --namespace my-team
```

Policy changes deploy through shadow evaluation first: the new bundle evaluates alongside the live one, and differences are logged before the switch. See the [Policy Guide](policy-guide.md) for the full Cedar schema, action classes, and typed values.

## Step 4: Register Your First Agent

### Create an AgentBOM

An AgentBOM declares what an agent is — its tools, models, prompts, egress domains, and requested trust tier. It is a CycloneDX 1.7 JSON document inside a signed DSSE envelope.

```bash
# Generate an AgentBOM from your agent's manifest
nexus-symbiote scan \
  --manifest agent-manifest.yaml \
  --sign-with ci-key.pem \
  --output agentbom.json
```

### Register with the gateway

```bash
# Submit the AgentBOM for review
tatarusctl registry submit agentbom.json --namespace my-team

# A security reviewer grants trust tier, autonomy level, and action classes
# (requires two reviewers for high-impact grants)
tatarusctl registry approve assistant-v1 \
  --trust-tier 1 \
  --autonomy-level L3 \
  --action-classes read_only,additive_write \
  --sign-with reviewer1.pem
```

The controller verifies the AgentBOM signature, checks that the image digest matches the SPIRE registration, and pins every tool definition by its `rfc8785-jcs-v2` hash.

## Step 5: Route Traffic Through TatarusGate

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
apiVersion: tatarus.example/v1alpha1
kind: RoutePolicy
metadata:
  name: assistant-to-model-policy
  namespace: my-team
spec:
  targetRef:
    name: assistant-to-model
  inspection:
    fastPath: required
    deepPath: on_escalation
  dataZones:
    defaultInputZone: zone2
  delegation:
    maxHops: 2
    stateIsolation: per_txn_pod
```

## Step 6: Verify

### Check a decision receipt

```bash
# List recent receipts
tatarusctl receipts list --namespace my-team --last 10

# Explain a specific trace
tatarusctl explain --trace-id abc123def456
```

The `explain` command joins the trace, the decision receipt, and the policy rule that decided, showing exactly why a call was allowed or denied.

### Run the kill drill

```bash
# Revoke a test identity and measure propagation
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

## Key Configuration Reference

| Field | Location | Description |
|-------|----------|-------------|
| `enforcement.mode` | `values.yaml` | `gateway`, `sidecar`, or `standalone` |
| `engine.policy.bundlePath` | `values.yaml` | Path to the signed Cedar policy bundle |
| `keyManager.provider` | `values.yaml` | `aws-kms`, `azure-keyvault`, `gcp-kms`, `pkcs11` |
| `auth.issuer` | `values.yaml` | OIDC issuer URL for user authentication |
| `spec.inspection.fastPath` | `RoutePolicy` CRD | `required`, `optional`, or `skip` |
| `spec.inspection.deepPath` | `RoutePolicy` CRD | `inline`, `hold`, `on_escalation`, or `skip` |
| `spec.delegation.maxHops` | `RoutePolicy` CRD | Maximum delegation depth (platform ceiling: 3) |
| `spec.delegation.stateIsolation` | `RoutePolicy` CRD | `per_txn_pod`, `single_user`, `per_request`, or `shared_mutable` |
| `spec.dataZones.defaultInputZone` | `RoutePolicy` CRD | Default zone for inputs: `zone1`, `zone2`, `zone3` |

---

Next: [Architecture](architecture.md) | [Policy Guide](policy-guide.md) | [Deployment Guide](deployment.md)
