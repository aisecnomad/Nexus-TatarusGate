# Getting Started

> **Nothing in this guide can be run today.** No chart, image, CLI or custom resource has been published. This page sketches the intended onboarding flow from the specification so that the design can be reviewed. It contains no install commands on purpose: do not add a chart repository, install a package or run a binary that claims to be TatarusGate until a release is announced in this repository.

## What a Deployment Will Need

| Dependency | Purpose |
|-----------|---------|
| Kubernetes | Runtime platform |
| SPIRE | Workload identity (SPIFFE SVIDs) |
| Key manager at FIPS 140-3 Level 3 (a cloud KMS or HSM service, or an on-premises HSM) | Root key custody |
| PostgreSQL | Registry, delegation records, audit index |
| Valkey | Security state, rate counters, caches |
| An OAuth 2.1 / OIDC identity provider | User authentication |

Supported versions will be stated with the first release. For evaluation only, a software key store can replace the HSM. It is labelled non-production, and the platform refuses high-impact routes on it.

## The Intended Flow

### Step 1: Deploy the foundation

Install one enforcement point with its Engine, the Token Service and the Revocation Service. Release 1a supports gateway mode only and does not inspect content. The means to deploy, observe and kill exist before anything enforces.

*Not available: no chart or configuration schema exists yet.*

### Step 2: Configure identity

- Register the enforcement point and each workload with SPIRE.
- Configure the identity provider to issue user tokens with an audience for TatarusGate, which acts as an OAuth 2.1 resource server.
- Optionally connect the identity provider's session-revocation events.

The gateway validates user tokens at the edge and exchanges them for scoped delegation tokens. A user bearer token never travels past the first enforcement point.

### Step 3: Write a first policy

TatarusGate uses [Cedar](https://www.cedarpolicy.com/). A deployment has a **platform floor** of forbid-only rules that needs two signers, and **team policy** with permits and forbids scoped to a namespace.

The example below is illustrative: attribute names are placeholders until the policy schema is fixed. The two patterns in it are not optional. A `forbid` guards every optional attribute it reads, so a missing value holds the call instead of slipping past it, and a rule that needs approval is a `forbid` annotated `@effect("require_approval")`. The [Policy Guide](policy-guide.md) explains both.

```cedar
// tg:scenario read-only-permit
// Allow the assistant agent to call read-only tools.
// The action class is the Registry grant in context, not the tool's own metadata.
permit(
  principal == Agent::"assistant-v1",
  action == Action::"tool_call",
  resource
)
when {
  context has action_class &&
  context.action_class == "read_only"
};

// tg:scenario financial-requires-approval
// Require approval for any financial action.
// Stock Cedar skips a forbid whose condition errors, so a missing approval
// record must make this condition true. It must not be an attribute error.
forbid(
  principal,
  action == Action::"tool_call",
  resource
)
when {
  context has action_class &&
  context.action_class == "financial" &&
  (if context has approval && context.approval has status
   then context.approval.status != "approved"
   else true)
};
```

A bundle goes through lint, publish-time proofs, tests against recorded requests, signing, shadow evaluation and a canary before it is published. Bundles are signed with the signers' own hardware tokens, never with a key file on disk, and the platform bundle needs two signers.

*Not available: no schema, bundle format or signing tool exists yet.*

### Step 4: Register a first agent

An AgentBOM declares what an agent is: its tools, models, prompts, egress domains, and the trust tier and autonomy level it requests. It is a CycloneDX 1.7 JSON document inside a signed DSSE envelope, produced by Nexus-Symbiote; see that project's own documentation for how to generate one.

An AgentBOM states facts and makes requests. It grants nothing. Two security reviewers sign the Registry entry that grants the action class, effect, trust tier and autonomy level. The controller verifies the AgentBOM signature and pins every tool definition by its digest.

*Not available: Registry admission arrives in a later release than the first route; see the [roadmap](roadmap.md).*

### Step 5: Route traffic

Routes use the Kubernetes Gateway API. A standard `HTTPRoute` attaches to the TatarusGate gateway:

```yaml
# Illustrative. The names are placeholders.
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

Per-route settings such as the inspection mode, the hop budget and state isolation will be set through TatarusGate custom resources. Their API group, kinds and fields are not defined yet. State isolation takes one of `per_txn_pod`, `single_user`, `per_request` or `shared_mutable`, and a missing value is treated as `shared_mutable`.

### Step 6: Verify

- Read a decision receipt for a request and check that it reconciles with the backend's record.
- Run the kill drill: revoke a test identity and measure propagation. The target is under 1 second at the 99th percentile in-cluster. It has not been measured.

## Planned CLI Surface

No `tatarusctl` binary exists. The specification names four subcommands, and nothing else should be assumed:

| Command | Purpose |
|---------|---------|
| `tatarusctl policy rollback` | Restore the last good bundle by signing its content again under a higher version |
| `tatarusctl inventory export` | Export the inventory of registered components |
| `tatarusctl verify release` | Check a release's signature, provenance and bill of materials |
| `tatarusctl evidence export` | Export an evidence pack |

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
