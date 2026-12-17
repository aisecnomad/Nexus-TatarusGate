# Getting Started

> **Status: Pre-Release 1a.** Part 1 runs locally from source **today** in under 5 minutes. The [engineering installation guide](how-to/install-pre-release-1a.md) covers the current binary packages, runtime images and read-only Helm chart. Part 2 below remains the broader planned production workflow; its **[future]** chart repository, CRDs and CLI commands are not supplied by that engineering chart.

---

## Part 1: Run and verify locally today (under 5 minutes)

Verify an allowed MCP tool call, a revoked denial, and signed receipt verification before touching cluster infrastructure.

### Local prerequisites

| Component | Required version | Used for |
|-----------|-----------------|----------|
| Unix OS + Git | Linux or macOS | Workspace checkout and Unix-socket drills |
| Python + `venv` + OpenSSL + SQLite | `3.12+` (`python3.12` for reference demo) | Reference gateway demo and local revocation drill |
| Rust toolchain (`rustup`) | `1.100.0` pinned via [`rust-toolchain.toml`](../rust-toolchain.toml) (MSRV `1.97.0`) | Rust kernel crates and `tatarusctl` |
| Go + `cgo` + C compiler | `1.26.12+` | Controller `-race` tests |

### 1. Prove allow + revoke + receipt verification (loopback demo)

From the repository root, launch the disposable single-tenant reference gateway (installs hash-locked wheels from [`reference/requirements.txt`](../reference/requirements.txt) in a temporary environment and cleans up on exit):

```bash
git clone https://github.com/aisecnomad/Nexus-TatarusGate.git
cd Nexus-TatarusGate
python3.12 -I reference/demo.py
```

Expected result: **three `PASS` lines** confirming:

1. **Allow path:** `catalog_lookup` passes auth, Cedar policy, tool pin check, and token exchange (`HTTP 200`, returns `Model Context Protocol`).
2. **Deny path:** After revoking the transaction, the identical request fails closed (`HTTP 401`).
3. **Audit path:** Seven signed decision receipts verify cleanly, then temporary keys and state are removed.

### 2. Build and test the Rust kernel, Go controller, and local drill

```bash
cargo test --workspace --locked
(cd controller && go test -race ./...)
python3 -B examples/local_drill.py "${CARGO_TARGET_DIR:-target}/debug/tatarusctl"
```

To measure local revocation propagation latency:

```bash
python3 examples/revocation_latency.py
```

### `tatarusctl` commands available today

Run `cargo run --locked -p tatarusctl -- --help` to inspect the full local CLI (`crates/tatarusctl`):

| Command | Purpose |
|---------|---------|
| `init-key`, `init-journal`, `repair-journal` | Generate Ed25519 keys; initialize or repair a checksummed revocation journal |
| `serve`, `kill`, `watch`, `revocation-checkpoint` | Run a local revocation authority, submit tenant-scoped kills, watch push/pull feeds, export signed checkpoints |
| `receipt-append`, `receipt-verify` | Append decision receipts to a local spool and verify signatures/chain heads against pinned keys |
| `policy verify`, `policy rollback-propose`, `policy rollback-cosign`, `policy rollback` | Verify DSSE-signed Cedar policy bundles against pinned trust roots and `VersionGuard` state; re-sign two-signer rollbacks, each signer on their own host with their own key (`rollback` needs both keys on one host and is for rehearsal) |

---

## Part 2: Target cluster deployment workflow **[future]**

The steps below map the planned production onboarding flow. Commands marked **[future]** are design targets; working commands are called out inline.

### Cluster prerequisites **[future]**

| Dependency | Version | Purpose |
|-----------|---------|---------|
| Kubernetes | `1.28+` | Runtime platform (with verified default-deny CNI) |
| SPIRE | `1.16+` | Workload identity (SPIFFE SVIDs bound to image digests) |
| Key manager | FIPS 140-3 Level 3 (AWS KMS, Azure Key Vault Managed HSM, Cloud KMS HSM, or PKCS#11 HSM) | Root key custody |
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

Minimal production-sane `values.yaml` (3 replicas across availability zones, HSM-backed key custody):

```yaml
enforcement:
  mode: gateway            # gateway | sidecar | standalone
  replicas: 3              # one per availability zone

engine:
  policy:
    bundlePath: /etc/tatarusgate/policy/bundle.tar.gz

keyManager:
  provider: aws-kms        # aws-kms | azure-keyvault | gcp-kms | pkcs11
  keyArn: arn:aws:kms:us-east-1:123456789012:key/example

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

*(Today: run `tatarusctl receipt-verify`, `examples/local_drill.py`, and `python3 examples/revocation_latency.py`.)*

```bash
# [future] Inspect recent receipts and explain a decision trace
tatarusctl receipts list --namespace my-team --last 10
tatarusctl explain --trace-id abc123def456

# [future] Measure kill-switch propagation (target: < 1 s p99 in-cluster)
tatarusctl drill kill --namespace my-team
```

---

## Progressive adoption path

Do not deploy every control on day one — mandating a full ten-component stack before developer onboarding drives teams toward shadow agents. Sequence adoption in two dimensions:

**1. Minimum Viable ACP first (monitor, then enforce):** Start with the core controls that break the Lethal Trifecta — **Agent Inventory & Identity**, **Observability**, **Gateway Tool Allowlisting & Deterministic Policy**, **Default-Deny Egress**, and **Kill Switch**. Observe real tool-call telemetry before locking allowlists so legitimate workflows are not broken.

**2. Identity maturity (`CRAWL → WALK → RUN`):**
- **Crawl:** Replace long-lived static API keys with short-lived, rotated credentials issued from a vault (≤ 1 h TTL).
- **Walk:** Issue one OIDC/OAuth workload identity per agent (never per team) with RFC 8693 OBO delegation for user-initiated flows.
- **Run:** Enforce SPIFFE/SPIRE X.509 SVIDs bound to AgentBOM image digests over mTLS.

**3. Route-risk promotion gates:** Roll out one risk class at a time; advance only after meeting the exit gate:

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
| `keyManager.provider` | `values.yaml` | Required | `aws-kms`, `azure-keyvault`, `gcp-kms`, or `pkcs11`; software evaluation store refuses high-impact routes |
| `auth.issuer` | `values.yaml` | Required | OIDC issuer URL for edge user authentication |
| `spec.inspection.routerMode` (proposed) | `RoutePolicy` CRD | `deep_on_risk` | `deep_on_risk`, `deep_always`, or `fast_only`. Routes with `code_execution` or `financial_transaction` cannot be set to `fast_only` |
| `spec.inspection.deepPath` (proposed) | `RoutePolicy` CRD | `hold` | `inline` or `hold`. High-impact calls always use `hold`, even on an `inline` route |
| `spec.inspection.fastPathOnMiss` | `RoutePolicy` CRD | `503` (fail closed) | Optional `pass_tainted` allows uninspected content on a clean tree and sets `untrusted_content` + `sensitive_data`. High-impact actions, external egress, model routes, memory writes, tier 2–3 destinations, and MNPI routes always return `503` on a miss |
| `spec.delegation.maxHops` (proposed) | `RoutePolicy` CRD | `2` | Hop budget for agents and agentic tool servers; platform ceiling `3` |
| `stateIsolation` | Registry entry | `shared_mutable` | Required per agent/MCP server; two reviewers sign `per_txn_pod`, `single_user`, `per_request`, or `shared_mutable` |

---

Next: [Architecture](architecture.md) · [Policy Guide](policy-guide.md) · [Deployment Guide](deployment.md) · [Release 1a Contract](release-contract.md)
