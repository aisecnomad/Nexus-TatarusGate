# Policy Guide

Every tool call, model route, and delegation request is evaluated against [Cedar](https://www.cedarpolicy.com/) policy before it proceeds.

> **Prerequisite:** [Architecture](architecture.md) for the eight-gate lifecycle.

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

**Platform floor.** Forbid rules only. Two signers to publish. Team policy cannot relax it.

**Team policy.** Permit and forbid rules scoped to a namespace. A team can raise inspection mode; only platform signers can lower it.

**External policy advisor (OPA/Rego).** Optional. Can **only restrict** — deny or hold. If down, consulted routes return 503; others continue.

### How rules reach the Engine

Author in Cedar directly, or write JSON/YAML that compiles to Cedar. The Engine evaluates Cedar — compilation is convenience, not translation.

---

## Cedar Basics for TatarusGate

Cedar has two policy effects (`permit` and `forbid`) with a **default-deny** evaluation rule:

| Effect | Meaning |
|--------|---------|
| `permit` | Allow the request if no `forbid` matches |
| `forbid` | Deny the request — overrides any `permit` |

**Default deny:** if no `permit` matches, the request is denied. Allowed only when at least one `permit` matches and **zero** `forbid` policies match.

**Errors.** Stock Cedar *skips* a policy whose condition raises an error. For a `permit`, safe. For a `forbid`, dangerous — the rule silently stops forbidding. TatarusGate closes this two ways:

1. **The Engine treats any error as a deny** — reason `policy_error`, every enforcement mode.
2. **Every `forbid` guards every optional attribute it reads.** An unguarded `forbid` fails validation at lint and is refused at load.

### Writing a forbid that cannot be skipped

The schema declares every attribute of the principal, of the resource and of the fixed context as required. The Engine writes each of them on every request, so a rule reads them directly, and where a fact is not recorded the Engine writes the dangerous reading: a tool with no class is in every high-impact class, and a tree whose taint record cannot be read counts as fully tainted.

Tool arguments are different, because a call may leave one out. The schema declares each argument as optional, in `context.input` (the typed value) and in `context.arg_zones` (its data zone). Guard each read of an argument with `has`, and make the missing case match:

```cedar
// Team bundle, namespace payments.
// Deny a refund above 500.00 USD, and deny a refund that names no amount.
@id("refund-limit")
forbid (
    principal,
    action == Tatarus::Action::"tools/call",
    resource == Tatarus::Tool::"erp/issue_refund"
)
when {
    if context.input has amount_usd
    then context.input.amount_usd.greaterThan(decimal("500.0000"))
    else true
};
```

Four rules follow from the specification:

- **A missing value restricts.** The `else` branch of a restricting rule is `true`. A rule that reads a value it cannot find must hold or deny, not pass.
- **Guard with `if … then … else true`.** `context.input has x && <condition on x>` in a `when` clause passes strict validation, and it does not match a call that leaves `x` out. Neither does `(context.input has x && <condition on x>) || <other>`, nor `if context.input has x then <condition on x> else <other>`: a call without `x` is stopped only when `<other>` holds. Write the guard as `if … then … else true`, and as `if … then … else false` in an `unless` clause. The loader accepts a `has` test only in a form where leaving the argument out cannot stop the rule from matching, whatever else the call holds, and it refuses a `forbid` or an approval rule that tests an argument in any other form. The forms it accepts are that `if` joined to other conditions with `&&` or `||` (which may themselves use `!`), `!` over the same `if` with `else false`, `!(context.input has x)` in a `when` clause, and `context.input has x && <condition on x>` in an `unless` clause. `!` over the `if … else true` form is refused: it is false for a call that leaves `x` out. The loader also refuses some correct rules, such as `(context.input has x && <condition on x>) || !(context.input has x)`, which means what the `if` means: telling that it is correct takes a solver. The validator rejects `!(context.input has x) || <condition on x>`.
- **Guards cover absence, not type.** A value of the wrong type never reaches a condition. The request is checked against the schema before any policy runs, and a mismatch is a deny with the reason `policy_error`.
- **Check the spelling of a guarded name.** The loader refuses a rule that tests a name the schema does not declare with `has`, and the finding names the path, such as `context.input.amuont_usd`. (A plain read of such a name is a validation error already.) Cedar's validator accepts the `has` test and reads it as false for every call, so a restricting rule written `if context.input has amuont_usd then … else true` would apply to every call, and a rule that holds a call for approval would ask an approver about each one. Fix the spelling, or declare the argument in the schema.

A `permit` is the other way round: a missing value must not grant. Write a limit in a permit as `when { if context.input has x then <the allowed case> else false }`.

### How a rule asks for approval

Cedar answers only allow or deny. A rule that needs approval is written as a `forbid` carrying the annotation `@effect("require_approval")`. Its condition stops matching once a verified approval **for that rule** is in the request context. The Engine reports a deny caused only by such rules as *require approval*.

```cedar
// Team bundle, namespace payments.
@id("refunds-need-approval")
@effect("require_approval")
@approvers("group:finance-leads")
@rota("finance-oncall")
forbid (
    principal,
    action == Tatarus::Action::"tools/call",
    resource == Tatarus::Tool::"erp/issue_refund"
)
unless { context.approved_rules.contains("payments::refunds-need-approval") };
```

- `unless` names the rule's own qualified ID (`<namespace>::<name>`). The loader rejects a missing clause or any other read of `approved_rules`.
- `@approvers` accepts `"self"` or `"group:<name>"`. Groups name a `@rota`. `@approver_count("2")` requires a group and two distinct people. `@code_mode` accepts `"compare"` or `"entry"`. Financial, destructive and two-approver calls require entry mode.
- The request needs every hold from the floor, team policy and advisor. Each approval satisfies only its own rule.
- Approval facts enter context only from a verified assertion. Team policy cannot set them.
- Each bundle declares its `annotationSemantics` version. The Engine rejects unsupported versions.
- Before opening an approval, the Engine re-evaluates as if all holds were satisfied. If the answer is still deny, it denies immediately.

### The TatarusGate Policy Model

Cedar's `principal`, `action`, `resource` triple maps to TatarusGate as follows:

| Cedar Concept | TatarusGate Mapping |
|--------------|---------------------|
| **Principal** | `Tatarus::Agent`: the current actor, named by its SPIFFE ID. The user the delegation tree acts for is `context.sub` |
| **Action** | The protocol method: `Tatarus::Action::"tools/call"` or `Tatarus::Action::"tools/list"`. The schema declares these two. Model routes, delegation and memory operations are not in it yet |
| **Resource** | `Tatarus::Tool`, named `<backend>/<tool>`: the tool as the Registry records it |

Cross-namespace calls need both teams: caller's team decides what its agents may do, owner's team decides who may use its tools.

All schema attributes are required except `input` and `arg_zones` members:

```
principal.namespace             // String, from the SPIFFE ID: decides which team's policy applies
principal.trust_domain          // String
principal.entry                 // String: the actor's Registry entry
principal.trust_tier            // Long 0-3: granted tier of the caller
principal.autonomy_level        // Long 1-5: granted level of the caller
resource.namespace              // String: the team that owns the tool's backend
resource.backend                // String: the Registry entry of the tool server
resource.name                   // String: the tool
resource.classes                // Set<String>: action classes from the Registry, never empty
resource.effect                 // String: read_only | additive | destructive
resource.high_impact            // Bool: whether any of the classes is high-impact
resource.server_trust_tier      // Long 0-3
resource.agentic                // Bool: the backend is registered as an agent
context.sub                     // String: who the delegation tree acts for
context.sub_is_user             // Bool
context.scope                   // Set<String>: scopes of the token presented for this backend
context.tree.untrusted_content  // Bool: the tree has touched Zone 3
context.tree.sensitive_data     // Bool: the tree carries sensitive data
context.tree.assumed            // Bool: taint was inferred from a snapshot, not read live
context.input                   // record: the typed tool arguments, each optional
context.arg_zones               // record: the data zone (1, 2 or 3) of each argument the call carries, each optional
context.record_in_task_scope    // Bool: result of the Engine's relationship check
context.mode                    // String: gateway | boundary_sidecar | cooperative_sidecar | middleware | tool_hook
context.boundary                // Bool: the agent cannot route around the enforcement point
context.high_assurance          // Bool: the route runs in high-assurance mode
context.hops_left               // Long: delegations to an agent the tree may still make
context.key_custody             // String: hardware | evaluation
context.approved_rules          // Set<String>: rules with a verified approval; read only in an approval clause
```

The base schema declares `input` and `arg_zones` as empty records. A deployment's schema adds its tools' arguments. Examples on this page assume:

```
input: { amount_usd?: decimal, query?: String },
arg_zones: { amount_usd?: Long, query?: Long },
```

---

## The Platform Floor

Forbid-only rules that ship with every deployment. No audit mode. Two signers to change.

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

### Signing the floor

Publishing requires two hardware-token signatures, publish-time proofs, and controller verification. One missing signature, expired signature, or failed proof → rejected. No override.

---

## Action Classes

Every tool carries an **action class** set by the reviewers who sign the grant — never by the tool's own metadata.

| Action Class | Examples | Default Policy Treatment |
|-------------|----------|------------------------|
| `code_execution` | Shell commands, script interpreters, code sandboxes | Sandboxed execution + deep-path audit on every call; approval required when the tree is tainted; operation templates for high-impact variants |
| `financial_transaction` | Payment transfers, invoice creation, trading operations | Per-call and cumulative limits, idempotency key, and deep-path audit on every call; entry-mode approval (or Secure Payment Confirmation where available) above the per-call/cumulative limit, two approvers above the higher tier |
| `production_filesystem` / `production_database` | Database writes, file mutations, infrastructure changes | Path allowlists / parsed read-only roles with row limits and timeouts; entry-mode approval for writes/deletes; preview digest bound in the approval signature and verified at dispatch (`expected-preview-digest`) |
| `external_sink` | Email, Slack, webhooks, external APIs | Taint rules apply; floor holds for approval when tree holds Zone 3 content and `sensitive_data` (teams may deny outright on `sensitive_data` alone) |

### High-Impact Actions

An action is **high-impact** when its class is `code_execution`, `financial_transaction`, `production_filesystem`, `production_database`, or `external_sink`. No class = most dangerous. Multiple classes = safeguards of each. `internal_record` is not high-impact.

| Action class | Always applied | Needs approval when |
|---|---|---|
| `code_execution` | Sandbox when the call crosses a gateway, and a deep-path audit on every call | The tree is tainted |
| `financial_transaction` | Per-call and cumulative limits, an idempotency key, entry-mode approval (with Secure Payment Confirmation where available), and a deep-path audit on every call | The call exceeds the configured per-call or cumulative limit (e.g., `500.00 USD` in the example above); two approvers above the higher threshold (e.g., `5,000.00 USD` below) |
| `production_filesystem` | Allowlists on resolved paths, preview digest bound at approval and checked at dispatch; reads follow the processing domain | The call writes or deletes (entry mode for destructive calls) |
| `production_database` | Read-only database roles for reads, parsed statements with row limits and timeouts, preview digest checked at dispatch; schema changes are denied | The call writes (entry mode for destructive calls) |
| `external_sink` | No extra rule beyond egress origin pinning | The tree holds Zone 3 content and sensitive data |

A high-impact call has a durable dispatch intent in the Receipt WAL before it is sent. The table lists the approval conditions. The signing page discloses when the backend cannot enforce `expected-preview-digest` at commit.

---

## Policy Examples

Each example is one bundle. The comment names the namespace; the loader qualifies `@id` with it.

### Allow a Specific Agent to Call a Read-Only Tool

```cedar
// Team bundle, namespace commerce.
// The inventory-reader agent may query the product catalog.
@id("inventory-reader-may-search")
permit (
    principal == Tatarus::Agent::"spiffe://prod.example/ns/commerce/sa/inventory-reader",
    action == Tatarus::Action::"tools/call",
    resource == Tatarus::Tool::"product-catalog/search"
)
when { resource.effect == "read_only" };
```

An effect missing from the Registry counts as destructive. If the principal, action and resource together cover every request, the loader checks for a missing condition and catches some unconditional permits. It can miss a tautology such as `context.hops_left >= 0`. Review the condition and test a request that must be denied.

### Require Approval for Every Financial Tool Call

```cedar
// Team bundle, namespace finance.
// Narrower than the floor: every financial call needs approval, not only those above the limit.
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
unless { context.approved_rules.contains("finance::financial-needs-approval") };
```

A tool with no class is in every high-impact class, so this rule holds it too.

### Deny an External Sink When the Tree Carries Sensitive Data

From Phase 3a the floor holds external-sink calls when the tree holds Zone 3 content **and** sensitive data. Until then, write your own rule:

```cedar
// Team bundle, namespace support.
// No external sink while the tree carries sensitive data.
@id("no-sensitive-data-to-external-sink")
forbid (
    principal,
    action == Tatarus::Action::"tools/call",
    resource
)
when {
    resource.classes.contains("external_sink") &&
    context.tree.sensitive_data
};
```

A tree whose taint record is missing, unsigned or out of date counts as carrying both kinds of taint, so this rule denies it.

### Ask Two Approvers Above a Higher Limit

Money is compared as a Cedar decimal with four places or as integer minor units, never as a float, and never without its currency. Here the argument name fixes the currency.

```cedar
// Team bundle, namespace finance.
// A financial call above 5,000.00 USD, or one that names no amount, needs two approvers.
@id("large-amount-two-approvers")
@effect("require_approval")
@approvers("group:finance-leads")
@approver_count("2")
@rota("finance-oncall")
forbid (
    principal,
    action == Tatarus::Action::"tools/call",
    resource
)
when {
    resource.classes.contains("financial_transaction") &&
    (if context.input has amount_usd
     then context.input.amount_usd.greaterThan(decimal("5000.0000"))
     else true)
}
unless { context.approved_rules.contains("finance::large-amount-two-approvers") };
```

Per-call thresholds are always paired with cumulative limits. The Token Service reserves the running total in the same transaction as the mint — a lost cache cannot reset it. `amount_usd` assumes a USD-denominated schema; non-USD deployments must declare their own currency attribute or pair a numeric amount with an ISO 4217 `currency` field.

### Require Approval When Zone 3 Content Reaches an External Sink

```cedar
// Team bundle, namespace support.
// Narrower than the floor: hold on Zone 3 content alone.
@id("zone3-to-external-sink-needs-approval")
@effect("require_approval")
@approvers("group:support-leads")
@rota("support-oncall")
forbid (
    principal,
    action == Tatarus::Action::"tools/call",
    resource
)
when {
    resource.classes.contains("external_sink") &&
    context.tree.untrusted_content
}
unless { context.approved_rules.contains("support::zone3-to-external-sink-needs-approval") };
```

### Stop Partner and Untrusted Agents From Delegating

The hop budget defaults to **2** (ceiling **3**), travels as `hops_left`, and drops by one at every delegation to an agent or an agentic tool server (`agentic: true`; non-agentic tools do not spend a hop; missing `agentic` defaults to `true`). A team can narrow who may delegate:

```cedar
// Team bundle, namespace partners.
// An agent at trust tier 2 or 3 may not call a backend that is itself an agent.
@id("partners-do-not-delegate")
forbid (
    principal,
    action == Tatarus::Action::"tools/call",
    resource
)
when {
    principal.trust_tier >= 2 &&
    resource.agentic
};
```

An agent with no recorded tier is read as untrusted, which is tier 3.

---

## Typed Values and Argument Rules

Gate 4 validates arguments against the pinned JSON Schema 2020-12, then converts money to Cedar decimals (four places) or integer minor units. An amount is never compared without its currency. Unconvertible values are errors; errors are denies.

Two facts per argument:

- **Value**: `context.input.<name>`, typed as the schema declares it
- **Zone**: `context.arg_zones.<name>`, the data zone the value came from, as the number 1, 2 or 3. An argument that arrives with no recorded zone reads as 3, the zone of content whose origin is not known. A zone that is not 1, 2 or 3, or a zone for an argument the call does not carry, is a deny with the reason `policy_error`.

### Argument-Level Conditions

```cedar
// Team bundle, namespace data.
// Deny a statement whose text comes from Zone 3.
// A call with no zone recorded for the statement is denied too.
@id("no-zone3-sql")
forbid (
    principal,
    action == Tatarus::Action::"tools/call",
    resource == Tatarus::Tool::"postgres/execute"
)
when {
    if context.arg_zones has query
    then context.arg_zones.query >= 3
    else true
};
```

### Record-Level Checks

For tools that operate on records (database rows, documents), the **Engine** runs the relationship check against the relationship store. Cedar cannot call out to a store, and no policy does. When a delegation starts from named records, such as one ticket, that set is stored on the transaction record and can only shrink. The check requires both the user's relationship to the record and the record's membership of that set. Policy reads the result as `context.record_in_task_scope`:

```cedar
// Team bundle, namespace crm.
// Allow updates only to records the user is related to and that are inside this task's scope.
@id("update-contact-in-scope")
permit (
    principal,
    action == Tatarus::Action::"tools/call",
    resource == Tatarus::Tool::"crm/update-contact"
)
when { context.record_in_task_scope };
```

### Short and Low-Entropy Values

Short or low-entropy values (boolean, small integer, single word) **never inherit trust** from appearing in a trusted context.

---

## Publish-Time Proofs

Every bundle runs **publish-time proofs** via `tatarus-pap` over `tatarus-policy::evaluate` (full SMT solver: planned per [D13](kernel/deviations.md)).

### What Proofs Verify

| Property | What It Means |
|----------|--------------|
| **Floor preservation** | No team `permit` rule can ever allow a request that a platform floor `forbid` denies (`forbid` always overrides `permit` in Cedar) |
| **No unscoped permits or malformed holds** | Every team `permit` constrains principal, action, resource, or condition; every `@effect("require_approval")` `forbid` carries its own `unless { context.approved_rules.contains("<ns>::<id>") }` guard; every optional attribute read in a `forbid` is fail-closed guarded |
| **Default-deny & advisor restrict-only** | With zero matching `permit` rules the decision is deny, and no external advisor or simulated-approval re-check can turn a deny into a permit |

A `permit` and `forbid` matching the same request is valid Cedar — `forbid` overrides `permit` by design.

Proofs run at bundle compilation in CI. A failed proof blocks signing and deployment.

### How It Works

`tatarus-pap` runs deterministic proofs against `tatarus-policy::evaluate` (boundary cases, missing attributes, simulated approvals). The target SMT pipeline encodes Cedar as constraints and searches for counterexamples.

---

## The External Policy Advisor (OPA)

### Integration model

- Sidecar or remote service, evaluated **after** Cedar
- `deny` refuses the request and `require_approval` adds holds. `allow` indicates no objection and cannot grant permission or lift a hold.
- Deadlines are 5 ms local and up to 50 ms remote. A missed deadline returns 503 on routes that consult the advisor.

### When to Use It

| Use Case | Why OPA |
|----------|---------|
| Complex relationship queries | Rego's data model handles graph traversals and joins |
| Legacy policy migration | Existing Rego policies run alongside Cedar during transition |
| External data sources | OPA can pull from external APIs within its deadline |

### The Relationship Store

[OpenFGA](https://openfga.dev/) handles ownership and team membership checks. The Engine checks the result against the delegation's task scope and passes `context.record_in_task_scope` to Cedar. On an outage or a missed 50 ms deadline, only read-only tools can use a cached result up to 5 s old.

---

## Policy Deployment

### The Lifecycle

```
Author ──► Review ──► Compile ──► Prove ──► Sign ──► Shadow ──► Canary ──► Enforce
```

1. **Author** — Cedar directly, or JSON/YAML that compiles to Cedar
2. **Review** — two-person for widening access; one for restrict-only
3. **Compile** — CI validates syntax and compiles JSON/YAML
4. **Prove** — publish-time proofs verify properties; failure blocks the pipeline
5. **Sign** — both platform and standalone team bundles require two distinct policy signers, even for restrictive changes
6. **Shadow** — the live bundle decides while the candidate runs alongside it and differences are logged
7. **Canary** — the candidate decides on canary nodes. Roll back automatically if denial or `policy_error` rates rise beyond configured thresholds
8. **Enforce** — publish to the fleet after the canary passes

### Signed Bundles

Before distribution the controller verifies each signature and signer against pinned roots. Invalid or missing signatures cause rejection. **Older versions are refused.** A rollback re-signs the last good policy under a higher version.

### Staged enforcement

Tunable controls ship off → audit mode (two weeks) → enforce. Foundations (authentication, tokens, default deny, pins, revocation, receipts, WAL) enforce from the first request.

---

## Registry and Grants

### How Components Are Registered

Every agent, tool, model, and MCP server has a Registry entry created from an [AgentBOM](architecture.md) — CycloneDX 1.7 JSON in a signed DSSE envelope.

### AgentBOM Fields

| Field | Kind | Gateway Setting |
|-------|------|----------------|
| Workload SPIFFE ID | Fact (checked against allowed prefixes) | TLS pins and the policy principal |
| Per-tool definition digest | Fact | Tool pins |
| Trust tier (0-3) | Request | See [Trust Tiers](#trust-tiers) |
| Autonomy level (L1-L5) | Request | See [Autonomy Levels](#autonomy-levels) |
| Declared egress domains | Request | Sandbox egress allowlist (after review) |
| Max delegation hops | Request | Hop budget (default 2, never above platform ceiling of 3) |
| Max spend per trace | Request | Budget with explicit ISO 4217 currency (never above owning team's budget) |

**An AgentBOM states facts and makes requests. It grants nothing.** Two security reviewers sign the grant. Effective setting = the more restrictive of requested and granted.

### Grant properties

- Two reviewer signatures required
- Version numbers only rise — Engine refuses older grants
- No valid signature = most dangerous reading
- Covers: action class, effect, taint labels, data zone, trust tier, autonomy level, processing domain, state isolation, egress, sandbox profile

### State Isolation Modes

Each agent and MCP server must declare `stateIsolation` in its Registry entry. A missing declaration counts as `shared_mutable`.

| Mode | Isolation Boundary | Operative Security Rule |
|------|--------------------|-------------------------|
| `per_txn_pod` | Dedicated pod per delegation tree (`txn`) | Strongest workload boundary; prevents cross-tree memory/state mixing even if the workload is compromised |
| `single_user` | Workload serves one human user at a time | Prevents cross-user mixing; trees for the same user still share workload state |
| `per_request` | Stateless per-request handling | Declared stateless by code; a compromised workload can still mix in-process state |
| `shared_mutable` | Multi-user shared mutable state (default if undeclared) | Any tree taint propagates across co-resident trees; **high-impact routes refuse multi-user `shared_mutable` workloads unless workload isolation is attested** |

---

## Trust Tiers

| Tier | Who it is | What follows from the tier |
|------|---------|-----------------|
| **0** | Internal | Scanner findings alert. Served from the internal enforcement pool, separate from partner and untrusted pools |
| **1** | Internal | Same division as tier 0 |
| **2** | Partner | A hosted third-party server is tier 2 or 3. What it returns is Zone 3 and its trees start tainted. A fast-path miss on a call to this tier is 503. A scanner finding holds the action for approval |
| **3** | Untrusted | Same Zone 3, taint, fast-path, and scanner treatment as tier 2. Review expiry quarantines tier 3 immediately |

Tiers 2–3 are the default for `remote_saas_mcp` (hosted third-party MCP servers). Teams can raise inspection mode; only platform signers can lower it.

---

## Autonomy Levels

| Level | Capability | Constraints |
|-------|-----------|-------------|
| **L1** | Read-only tools | No writes of any kind |
| **L2** | Read-only tools | No writes of any kind |
| **L3** | Write within ownership checks | Additive writes to records the user owns; relationship store verifies ownership |
| **L4** | May request destructive actions | Destructive actions always require approval |
| **L5** | May request destructive actions | Destructive actions always require approval |

Requested in the AgentBOM, granted or narrowed by reviewers. Determines what an agent may request; policy further constrains within that envelope.

---

## Further reading

[Architecture](architecture.md) · [Security Model](security-model.md) · [Deployment](deployment.md) · [Compliance](compliance.md)
