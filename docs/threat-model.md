# Nexus-TatarusGate Threat Model

TatarusGate assumes **every model can be talked into anything** and **any single component can be compromised**.

## OWASP Top 10 for Agentic Applications (2026) Mapping

| Risk | Implemented Controls | Package / Verification | Residual Risk |
| --- | --- | --- | --- |
| **ASI01 Agent Goal Hijack** | Out-of-model Cedar floor, Data Zones (`1`/`2`/`3`), cache-stable Spotlighting, Fast/Deep inspection, taint exfiltration/mutation rules | [`pkg/policy`](../pkg/policy/policy.go), [`pkg/inspection`](../pkg/inspection/inspection.go) | Hijacked agent can still perform permitted non-approval actions (including in-scope L3+ additive `internal_record` writes); pasted text unless `pastedContent: demote` |
| **ASI02 Tool Misuse & Exploitation** | Strict JSON parsing (no dup keys), JSON Schema 2020-12, 4-place decimals + ISO 4217, `context.arg_zones`, cumulative atomic limits, Operation Templates | [`pkg/jcs`](../pkg/jcs/jcs.go), [`pkg/vault`](../pkg/vault/vault.go), [`pkg/identity`](../pkg/identity/identity.go) | Harm strictly within permitted arguments; `unknown` outcome until resolved |
| **ASI03 Identity & Privilege Abuse** | SPIFFE SVIDs bound to image+`pod_uid`, `at+jwt` pinned alg, single `aud`, `cnf` binding, only-audience exchange, 15m renewal window, HA proofs, IdP revocation | [`pkg/identity`](../pkg/identity/identity.go), [`pkg/revocation`](../pkg/revocation/revocation.go) | Compromised workload acts as itself until revoked; compromised PEP holds default-mode trees up to 15m |
| **ASI04 Agentic Supply Chain** | Ed25519 DSSE AgentBOMs, pinned SLSA builders & source repos (LiteLLM Oct-2026 defense), `rfc8785-jcs-v2` tool pins & drift quarantine, skill directory pinning | [`pkg/registry`](../pkg/registry/registry.go), [`pkg/memory`](../pkg/memory/memory.go) | Malicious tool approved by two reviewers; hosted server behavioral change without schema change |
| **ASI05 Unexpected Code Execution** | Kata/gVisor sandboxes, `proxy_shim` (`maxConcurrency: 1` + pool flush), zero credentials in sandbox, default-deny egress, Operation Templates, no proxy stdio spawning | [`cmd/tatarus-shim`](../cmd/tatarus-shim/main.go), [`deploy/k8s/sandbox-profile.yaml`](../deploy/k8s/sandbox-profile.yaml) | Hypervisor/sandbox escape; fail-open coding agent hooks |
| **ASI06 Memory & Context Poisoning** | `personal`/`team` x `curated`/`scratchpad` (7d TTL), tainted writes forced to scratchpad, rewriting-store provenance index, erasure tombstones, bidi rule-file rejection | [`pkg/memory`](../pkg/memory/memory.go) | Unmediated stores outside gateway/middleware |
| **ASI07 Insecure Inter-Agent Comms** | mTLS 1.3, signed Agent Cards, per-operation A2A authz & task ownership, hop spending by callee kind, partner RFC 9421 signatures + replay cache | [`pkg/pep`](../pkg/pep/pep.go), [`pkg/identity`](../pkg/identity/identity.go) | Partner compromised inside its own trust domain |
| **ASI08 Cascading Failures** | Hop budget (`<= 3`), call budget (`200/txn`), tenant bulkheads, freshness degradation ladder, per-tenant Deep-Path reservations | [`pkg/pep`](../pkg/pep/pep.go), [`pkg/revocation`](../pkg/revocation/revocation.go) | Shared fail-closed dependency outage beyond SLA |
| **ASI09 Human-Agent Trust Exploitation** | Separate-origin Approval Verifier, independent Token Service notice, 8-char keyed entry MAC over `H`, preview binding, rate limits, rota exclusions, phishing drills | [`pkg/approval`](../pkg/approval/approval.go) | Approver approving an accurately displayed harmful request |
| **ASI10 Rogue Agents** | Named owner + gradual review expiry, `< 1 s` kill switch, continuous kill drill, `Nexus-ShadowScan` Capability Card reconciliation + findings loop | [`pkg/registry`](../pkg/registry/registry.go), [`pkg/revocation`](../pkg/revocation/revocation.go) | Agents never crossing an enforcement point until discovered |

## Component Compromise Blast-Radius Matrix

| Compromised Component | Attacker Capability | Structural Containment |
| --- | --- | --- |
| **Enforcement Point / Engine** | Inspect/alter traffic on that node; renew default-mode trees up to 15m; alter standard receipts until 10s checkpoint leaves node | Cannot mint tokens, clear taint, forge other nodes' receipts, or exchange outside assigned namespaces; HA routes & deeper hops need agent proof; high-impact intents go to Receipt WAL off-node first; detected via mint-log reconciliation |
| **Approval Broker** | Delay, drop, or misroute ticket notifications | Runs on separate origin — **cannot obtain a WebAuthn signature**; tickets, challenges, and independent notices belong exclusively to Token Service |
| **Approval Verifier** | Attempt to show Request A while signing Request B | Defeated by mandatory **Entry-Mode 8-char keyed MAC** sent via Token Service's independent notice channel (financial, destructive, dual-approver calls) |
| **Fast-Path / Deep-Path Service** | View inspected content; falsely pass malicious content | Holds **zero credentials** and **cannot grant permits**; deterministic Cedar policy, taint, and human approval still hold |
| **Administration (Controller / PAP / Registry)** | Push modified config | Bundles require two distinct hardware signers the controller lacks; rollback refused; Engine verifies reviewer-signed grants and freshness heartbeat (signed by key controller cannot use) |
| **Token Service** | Mint delegation tokens & accept approvals (highest-value target) | Root keys held in FIPS 140-3 L3 HSM; immutable mint log reconciled against decision receipts & WAL intents detects unauthorized mints; PEPs enforce policy & backend pins |
