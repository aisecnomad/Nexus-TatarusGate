# Policy Guide

How to write, verify, and deploy authorization policies in TatarusGate.

TatarusGate uses [Cedar](https://www.cedarpolicy.com/) as its policy language. Every tool call, model route, and delegation request is evaluated against Cedar policy before it proceeds. This guide covers the policy architecture, practical examples, and the deployment lifecycle.

> **Prerequisite reading:** [Architecture](architecture.md) for the eight-gate lifecycle and the Engine's role in it.

---

## Policy Architecture

Authorization in TatarusGate has two layers and one external advisor.

```
┌──────────────────────────────────────────────┐
│            Platform Floor                     │
│  (forbid-only · two signers · immutable)     │
│                                               │
│  ┌────────────────────────────────────────┐  │
│  │          Team Policy                   │  │
│  │  (permit or forbid within the floor)   │  │
│  │                                        │  │
│  │  ┌──────────────────────────────────┐  │  │
│  │  │  External Advisor (OPA/Rego)     │  │  │
│  │  │  (restrict-only: deny or hold)   │  │  │
│  │  └──────────────────────────────────┘  │  │
│  └────────────────────────────────────────┘  │
└──────────────────────────────────────────────┘
```

**Platform floor.** Forbid rules only. Requires two signers to publish. Team policy cannot relax it. It encodes the invariants that protect the entire deployment: authentication, delegation verification, default deny, pin checks, revocation, and receipt writing.

**Team policy.** Permit and forbid rules scoped to a team's namespace. This is where most day-to-day authorization decisions live — which agents can call which tools, under what conditions, with what approvals. A team can raise a route's inspection mode; only the platform signers can lower it.

**External policy advisor (OPA/Rego).** An optional sidecar for complex queries — relationship lookups, legacy policy migration, or checks that benefit from Rego's data model. It can **only restrict**: deny or hold a request. It can never permit. If the advisor is down, routes that consult it return 503; unaffected routes continue.

### How Rules Reach the Engine

You can author policy in Cedar directly, or write rules in JSON/YAML that compile to Cedar. Either way, the Engine evaluates Cedar. The compilation step is a convenience, not a translation layer — the Cedar that runs is what gets verified.

---

## Cedar Basics for TatarusGate

Cedar has three policy effects:

| Effect | Meaning |
|--------|---------|
| `permit` | Allow the request if no `forbid` overrides |
| `forbid` | Deny the request unconditionally — overrides any `permit` |
| `deny` (implicit) | If no `permit` matches, the request is denied |

**Evaluation rule:** a request is allowed only if at least one `permit` matches and **zero** `forbid` rules match. An error during evaluation — a malformed request, a missing attribute, an exception in a condition — is treated as a **deny**, in every mode, always.

Stock Cedar does not do that by itself. A policy whose condition errors is skipped, and a skipped `forbid` does not forbid. If any `permit` still matches, the decision is **Allow**. Every example below is written so the restrictive outcome is a condition that evaluates to `true`, including when the optional attribute is absent. The Engine also denies when evaluation reports an error. Both are required: a guarded condition, and deny-on-error. Do not write `||` as a guard. When its left side is false, Cedar evaluates the right side, so `context has approval || context.approval.status == "approved"` errors on a missing record.

### The TatarusGate Policy Model

Cedar's `principal`, `action`, `resource` triple maps to TatarusGate as follows:

| Cedar Concept | TatarusGate Mapping |
|--------------|---------------------|
| **Principal** | The actor chain: the user (`sub`), the agent (SPIFFE ID), and the delegation path that led here |
| **Action** | The operation: `Action::"tool_call"`, `Action::"model_route"`, `Action::"delegation"`, `Action::"memory_read"`, `Action::"memory_write"` |
| **Resource** | The target: the backend, its Registry entry, the specific tool, and its action class |

The Engine also exposes **context** attributes for conditions:

```
context.taint.untrusted_content    // bool — tree has touched Zone 3
context.taint.sensitive_data       // bool — tree carries sensitive data
context.data_zones                 // set of zones present in the request
context.delegation.hop_count       // int — current hop depth
context.delegation.hop_budget      // int — remaining hops
context.cost.currency              // string — ISO 4217 code. A cap names one currency
context.cost.accumulated_minor     // long — spend so far, in integer minor units
context.cost.this_call_minor       // long — this call, in integer minor units
context.action_class               // string — from the Registry entry
context.trust_tier                 // int 0-3 — granted tier of the caller
context.autonomy_level             // int 1-5 — granted level of the caller
context.enforcement_mode           // string — gateway|sidecar|middleware|hook
context.approval.status            // string — none|pending|approved
context.inspection.fast_path       // string — pass|flag|skip
context.inspection.deep_path       // string — pass|flag|skip|pending
```

---

## The Platform Floor

The platform floor is the set of `forbid` rules that every deployment ships. They encode invariants that cannot be turned off, have no audit mode, and require two signers to change.

### What the Floor Enforces

| Invariant | Rule |
|-----------|------|
| Authentication required | Forbid any request without a verified identity |
| Delegation tokens checked | Forbid any cross-hop request without a valid, unexpired, audience-matched, key-bound token |
| Default deny | No `permit` in the floor — if no team policy permits, the request is denied |
| Tool pins verified | Forbid any tool call where the definition digest does not match the Registry pin |
| Revocation checked | Forbid any request from a revoked identity, tree, or tool |
| Receipts written | Forbid any decision that does not produce a signed receipt |
| Receipt WAL for high-impact | Forbid dispatching a high-impact action before its intent is durable in the Receipt WAL |
| Errors deny | Forbid any request whose policy evaluation raised an error |

**These rules have no audit mode.** They enforce from the first request. They are the foundation on which everything else stands.

### Signing the Floor

The platform floor is a signed policy bundle. Publishing it requires:

1. Two signers from the platform security team (hardware token signatures)
2. Publish-time proofs from the SMT solver (see [Publish-Time Proofs](#publish-time-proofs))
3. Verification by the controller before distribution

A bundle with one signature, an expired signature, or a failed proof is rejected. There is no override.

---

## Action Classes

Every tool in the Registry carries an **action class** that determines policy treatment. The class is set by the security reviewers who sign the grant — never by the tool's own metadata.

| Action Class | Examples | Default Policy Treatment |
|-------------|----------|------------------------|
| `code_execution` | Shell commands, script interpreters, code sandboxes | Sandboxed execution required; operation templates for high-impact variants |
| `financial` | Payment transfers, invoice creation, trading operations | Approval required; cumulative limits per user, agent, and time window |
| `production_filesystem` / `production_database` | Database writes, file mutations, infrastructure changes | Approval required for destructive operations; preview digest checked at dispatch |
| `external_sink` | Email, Slack, webhooks, external APIs | Taint rules apply; denied when tree carries `sensitive_data` without explicit grant |

### High-Impact Actions

An action is **high-impact** when its Registry action class is one of `code_execution`, `financial`, `production_filesystem`, `production_database`, or `external_sink`. Reviewers assign the class when they sign the grant. A tool with no class is treated as the most dangerous one, and a tool in more than one class carries the safeguards of each. `internal_record`, ordinary writes to internal business records, is not high-impact.

What each class always applies, and when it needs approval:

| Action class | Always applied | Needs approval when |
|---|---|---|
| `code_execution` | Sandbox when the call crosses a gateway, and a deep-path audit on every call | The tree is tainted |
| `financial` | Per-call and cumulative limits, an idempotency key, and a deep-path audit on every call | The call is above the limit. Two approvers above a higher limit |
| `production_filesystem` | Allowlists on resolved paths. Reads follow the processing domain | The call writes or deletes |
| `production_database` | Read-only database roles for reads. Statements are parsed, with row limits and timeouts. Schema changes are denied | The call writes |
| `external_sink` | No extra rule | The tree holds Zone 3 content and sensitive data |

A high-impact call has a durable dispatch intent in the Receipt WAL before it is sent. Approval is the condition in the table, not an extra requirement on every call in the class.

---

## Policy Examples

### Allow a Specific Agent to Call a Read-Only Tool

```cedar
// tg:scenario catalog-read-permit
// Team policy: the inventory-reader agent may query the product catalog.
// `has` keeps a missing method from becoming an evaluation error.
permit (
    principal == Agent::"spiffe://prod/ns/commerce/sa/inventory-reader",
    action == Action::"tool_call",
    resource == Tool::"product-catalog/search"
)
when {
    resource has method &&
    resource.method == "read"
};
```

### Require Approval for Financial Tool Calls

```cedar
// tg:scenario financial-requires-approval
// Team policy: any financial tool call requires human approval.
// A missing approval record forbids. The condition does not read an
// optional attribute unless `has` has already confirmed it.
forbid (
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

### Deny External Sink When Tree Is Tainted

```cedar
// tg:scenario tainted-external-sink
// Team policy: no external sink access when carrying sensitive data.
// A missing taint record counts as tainted, so the forbid fires.
forbid (
    principal,
    action == Action::"tool_call",
    resource
)
when {
    context has action_class &&
    context.action_class == "external_sink" &&
    (if context has taint && context.taint has sensitive_data
     then context.taint.sensitive_data
     else true)
};
```

### Enforce Per-User Spend Limits

```cedar
// tg:scenario spend-cap
// Team policy: cap per-tree financial spend at 5000 minor units (50.00 USD).
// Cedar has no `+` or `>` on decimals; those operators error, the forbid is
// skipped, and a matching permit allows the call. Money is integer minor units.
// A financial call with no cost record is forbidden.
forbid (
    principal,
    action == Action::"tool_call",
    resource
)
when {
    context has action_class &&
    context.action_class == "financial" &&
    (if context has cost &&
        context.cost has currency &&
        context.cost.currency == "USD" &&
        context.cost has accumulated_minor &&
        context.cost has this_call_minor
     then context.cost.accumulated_minor + context.cost.this_call_minor > 5000
     else true)
};
```

### Require Approval When Zone 3 Content Targets an External Destination

```cedar
// tg:scenario zone3-external-approval
// Team policy: Zone 3 content aimed at an external sink requires approval.
// A missing zone set or a missing approval record forbids.
forbid (
    principal,
    action == Action::"tool_call",
    resource
)
when {
    context has action_class &&
    context.action_class == "external_sink" &&
    (if context has data_zones
     then context.data_zones.contains(Zone::"zone_3")
     else true) &&
    (if context has approval && context.approval has status
     then context.approval.status != "approved"
     else true)
};
```

### Limit Delegation Depth for a Specific Agent Class

```cedar
// tg:scenario hop-limit
// Team policy: trust tier 2 and above get at most 2 hops.
// A missing tier or hop count forbids. The tier is the Registry grant in
// context, not an attribute the caller entity asserts.
forbid (
    principal,
    action == Action::"delegation",
    resource
)
when {
    (if context has trust_tier &&
        context has delegation &&
        context.delegation has hop_count
     then context.trust_tier >= 2 && context.delegation.hop_count >= 2
     else true)
};
```

---

## Typed Values and Argument Rules

Policy can inspect tool arguments when the route enables it. Each argument carries:

- **Value** — the argument content (typed: string, number, boolean, array, object)
- **Zone** — which data zone the value came from (Zone 1, 2, or 3)
- **Provenance** — whether it was supplied by the user, generated by the model, or retrieved from memory/tools

### Argument-Level Conditions

```cedar
// tg:scenario argument-zone
// Deny a database write where the query's zone is missing or is Zone 3.
forbid (
    principal,
    action == Action::"tool_call",
    resource == Tool::"postgres/execute"
)
when {
    (if context has arguments &&
        context.arguments has query &&
        context.arguments["query"] has zone
     then context.arguments["query"].zone == Zone::"zone_3"
     else true)
};
```

### Record-Level Checks

For tools that operate on records (database rows, documents), policy can check ownership at the record level through the relationship store:

```cedar
// tg:scenario record-owner-permit
// Allow updates only when the relationship store has already answered that
// the user owns the contact. Cedar has no method calls. A missing answer
// does not match this permit, so the default is deny.
permit (
    principal,
    action == Action::"tool_call",
    resource == Tool::"crm/update-contact"
)
when {
    context has relationships &&
    context.relationships has user_owns_contact &&
    context.relationships.user_owns_contact
};
```

### Short and Low-Entropy Values

A value that is short or low-entropy (a boolean, a small integer, a single word) **never inherits trust** from appearing somewhere in a trusted context. This prevents an attacker from getting a Zone 3 value accepted as trusted merely because the same value exists in a Zone 1 source.

---

## Publish-Time Proofs

Every policy bundle includes **proofs** generated by the Cedar SMT solver, built on the Engine's own evaluation code.

### What Proofs Verify

| Property | What It Means |
|----------|--------------|
| **No conflicting fire** | No two rules in the bundle can both match the same request and disagree on the effect |
| **Floor preservation** | No team policy rule overrides a platform floor `forbid` |
| **Completeness** | Every action class has at least one `permit` path and the default is deny |

Proofs are computed at bundle compilation time in CI. A bundle with a failed proof cannot be signed and cannot be deployed. This catches policy conflicts before they reach production, not after.

### How It Works

The SMT solver encodes the Cedar policy as constraints and searches for a counterexample — a request that would violate one of the properties. If no counterexample exists, the proof holds. If one is found, the proof fails and the offending rules are reported.

This is not testing (which checks specific cases). It is **verification** (which proves a property holds for all possible inputs).

---

## The External Policy Advisor (OPA)

For teams migrating from OPA/Rego or needing complex data-driven queries, TatarusGate supports an external policy advisor.

### Integration Model

- The advisor runs as a sidecar or remote service
- It evaluates **after** Cedar policy, only on routes configured to consult it
- It can return `deny` or `hold` — never `permit`
- **Deadlines:** 5 ms for a local sidecar, up to 50 ms for a remote advisor
- If the advisor misses its deadline or is down, the route returns 503; other routes are unaffected

### When to Use It

| Use Case | Why OPA |
|----------|---------|
| Complex relationship queries | Rego's data model handles graph traversals and joins |
| Legacy policy migration | Existing Rego policies run alongside Cedar during transition |
| External data sources | OPA can pull from external APIs within its deadline |

### The Relationship Store

TatarusGate integrates [OpenFGA](https://openfga.dev/) as its relationship store for ownership and team membership checks. Cedar policy queries it through context attributes (e.g., `context.relationships.check()`). The store has a 50 ms deadline; cached answers are used for read-only tools for up to 5 seconds.

---

## Policy Deployment

### The Lifecycle

```
Author ──► Review ──► Compile ──► Prove ──► Sign ──► Shadow ──► Canary ──► Enforce
```

1. **Author.** Write Cedar rules or JSON/YAML that compiles to Cedar.
2. **Review.** Two-person review for any change that widens access. A single reviewer suffices for changes that only restrict.
3. **Compile.** The CI pipeline compiles JSON/YAML to Cedar and validates syntax.
4. **Prove.** The SMT solver verifies the properties above. A failed proof blocks the pipeline.
5. **Sign.** Two signers for the platform floor. One signer for team policy that only restricts; two signers for team policy that permits.
6. **Shadow.** The new bundle evaluates alongside the live bundle. Disagreements are logged but the live bundle decides.
7. **Canary.** The new bundle decides on 5% of traffic for 30 minutes.
8. **Enforce.** The new bundle becomes live. Automatic rollback if the availability budget burns.

### Signed Bundles

Policy bundles are signed artifacts. The controller verifies the signature and the signer's identity against pinned roots before distributing a bundle to enforcement points. A bundle with an invalid or missing signature is rejected. **Rollback to an older bundle version is refused** — this prevents an attacker who compromises the administration path from reverting to a weaker policy.

### Staged Enforcement

New **tunable controls** (inspection verdicts, taint rules, team policy, AgentBOM verification) ship off, run in audit mode for two weeks, then enforce. The **foundations** (authentication, token checks, default deny, pins, revocation, receipts, Receipt WAL) have no audit mode and enforce from the first request.

---

## Registry and Grants

### How Components Are Registered

Every agent, tool, model, and MCP server has a Registry entry. The entry is created from an [AgentBOM](architecture.md) — a CycloneDX 1.7 JSON document inside a signed DSSE envelope.

### AgentBOM Fields

| Field | Kind | Gateway Setting |
|-------|------|----------------|
| Workload SPIFFE ID | Fact (checked against allowed prefixes) | TLS pins and the policy principal |
| Per-tool definition digest | Fact | Tool pins |
| Trust tier (0-3) | Request | See [Trust Tiers](#trust-tiers) |
| Autonomy level (L1-L5) | Request | See [Autonomy Levels](#autonomy-levels) |
| Declared egress domains | Request | Sandbox egress allowlist (after review) |
| Max delegation hops | Request | Hop budget (never above platform ceiling of 3) |
| Max spend per trace | Request | Budget (never above owning team's budget) |

**An AgentBOM states facts and makes requests. It grants nothing.** The grant comes from two security reviewers who sign the Registry entry. The effective setting is the **more restrictive** of what was requested and what was granted.

### Grant Properties

- Grants are signed by two security reviewers
- Grant version numbers **only rise** — the Engine refuses a grant older than what it holds
- A value with no valid signature is treated as the most dangerous option
- Grants cover: action class, effect, taint labels, data zone, trust tier, autonomy level, processing domain, state isolation, egress, and sandbox profile

---

## Trust Tiers

| Tier | Who it is | What follows from the tier |
|------|---------|-----------------|
| **0** | Internal | Scanner findings alert. Served from the internal enforcement pool, separate from partner and untrusted pools |
| **1** | Internal | Same division as tier 0 |
| **2** | Partner | A hosted third-party server is tier 2 or 3. What it returns is Zone 3 and its trees start tainted. A fast-path miss on a call to this tier is 503. A scanner finding holds the action for approval |
| **3** | Untrusted | Same Zone 3, taint, fast-path, and scanner treatment as tier 2. Review expiry quarantines tier 3 immediately |

Tiers 2 and 3 are the default for the `remote_saas_mcp` admission track (hosted third-party MCP servers). A team can raise a route's inspection mode; only platform signers can lower it.

---

## Autonomy Levels

| Level | Capability | Constraints |
|-------|-----------|-------------|
| **L1** | Read-only tools | No writes of any kind |
| **L2** | Read-only tools | No writes of any kind |
| **L3** | Write within ownership checks | Additive writes to records the user owns; relationship store verifies ownership |
| **L4** | May request destructive actions | Destructive actions always require approval |
| **L5** | May request destructive actions | Destructive actions always require approval |

The autonomy level is requested in the AgentBOM and granted (or narrowed) by security reviewers. It determines what classes of tool actions an agent is allowed to even request — policy then further constrains within that envelope.

---

## Further Reading

- [Architecture](architecture.md) — the system design and eight-gate lifecycle
- [Security Model](security-model.md) — threat model and trust boundaries
- [Deployment Guide](deployment.md) — how policy bundles are distributed across topologies
- [Compliance](compliance.md) — how policy decisions map to framework controls
