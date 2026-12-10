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

Cedar has two policy effects (`permit` and `forbid`) with a **default-deny** evaluation rule:

| Effect | Meaning |
|--------|---------|
| `permit` | Allow the request if no `forbid` matches |
| `forbid` | Deny the request — overrides any `permit` |

**Default deny & evaluation rule:** if no `permit` matches, the request is denied. A request is allowed only if at least one `permit` matches and **zero** `forbid` policies match.

**Errors.** Stock Cedar *skips* a policy whose condition raises an error, such as reading an attribute that is absent. For a `permit` that is safe: the permit does not apply. For a `forbid` it is not: the rule silently stops forbidding and the request can be allowed. TatarusGate closes this in two independent ways, and a policy author is responsible for the second:

1. **The Engine treats any error as a deny.** Any failure to build the request, load an entity or evaluate a policy ends in a deny with the reason `policy_error`, in every enforcement mode. The Engine does not rely on Cedar's own handling of a missing value.
2. **Every `forbid` guards every optional attribute it reads**, so that it never raises the error in the first place. A bundle with an unguarded `forbid` fails strict validation against the schema: lint reports it before signing, and an Engine refuses to load it.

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

- The `unless` clause names the rule's own qualified ID, `<namespace>::<name>`. The loader refuses an approval rule without that clause, and refuses any other read of `approved_rules`.
- The annotations say who is asked. `@approvers` is `"self"`, the user the tree acts for, or `"group:<name>"`. A rule that names a group names its rota with `@rota`. `@approver_count("2")` asks for two different approvers, which needs a group. `@code_mode` is `"compare"` or `"entry"`. A rule can ask for entry mode and cannot lower it: a financial transaction, a destructive call and a call that needs two approvers are approved in entry mode whatever the rule states.
- Approval is given per rule. One rule's approval never lifts another, and a request needs every hold that applies to it, from the floor, team policy and the advisor.
- Approval facts enter the context only from an assertion the Engine has verified. A team policy cannot set them.
- Before it opens an approval, the Engine evaluates the request again as if every hold were satisfied. If the answer would still be a deny, it denies at once, so nobody is asked in vain.
- The reading of the annotation is TatarusGate's own. Every bundle names its `annotationSemantics` version, and an Engine refuses a bundle whose version it does not implement.

### The TatarusGate Policy Model

Cedar's `principal`, `action`, `resource` triple maps to TatarusGate as follows:

| Cedar Concept | TatarusGate Mapping |
|--------------|---------------------|
| **Principal** | `Tatarus::Agent`: the current actor, named by its SPIFFE ID. The user the delegation tree acts for is `context.sub` |
| **Action** | The protocol method: `Tatarus::Action::"tools/call"` or `Tatarus::Action::"tools/list"`. The schema declares these two. Model routes, delegation and memory operations are not in it yet |
| **Resource** | `Tatarus::Tool`, named `<backend>/<tool>`: the tool as the Registry records it |

A call from one namespace to a tool that another namespace owns needs both teams. The caller's team decides what its agents may do, and the owner's team decides who may use its tools.

The schema fixes the attributes a policy may read. All of them are required, except the members of `input` and `arg_zones`:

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

The base schema declares `input` and `arg_zones` as empty records, so under it no policy can read an argument. A deployment's schema declares the arguments of its approved tools. The examples on this page assume these two declarations:

```
input: { amount_usd?: decimal, query?: String },
arg_zones: { amount_usd?: Long, query?: Long },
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
| `code_execution` | Shell commands, script interpreters, code sandboxes | Sandboxed execution + deep-path audit on every call; approval required when the tree is tainted; operation templates for high-impact variants |
| `financial_transaction` | Payment transfers, invoice creation, trading operations | Per-call and cumulative limits, idempotency key, and deep-path audit on every call; entry-mode approval (or Secure Payment Confirmation where available) above the per-call/cumulative limit, two approvers above the higher tier |
| `production_filesystem` / `production_database` | Database writes, file mutations, infrastructure changes | Path allowlists / parsed read-only roles with row limits and timeouts; entry-mode approval for writes/deletes; preview digest bound in the approval signature and verified at dispatch (`expected-preview-digest`) |
| `external_sink` | Email, Slack, webhooks, external APIs | Taint rules apply; floor holds for approval when tree holds Zone 3 content and `sensitive_data` (teams may deny outright on `sensitive_data` alone) |

### High-Impact Actions

An action is **high-impact** when its Registry action class is one of `code_execution`, `financial_transaction`, `production_filesystem`, `production_database`, or `external_sink`. Reviewers assign the class when they sign the grant. A tool with no class is treated as the most dangerous one, and a tool in more than one class carries the safeguards of each. `internal_record`, ordinary writes to internal business records, is not high-impact.

What each class always applies, and when it needs approval:

| Action class | Always applied | Needs approval when |
|---|---|---|
| `code_execution` | Sandbox when the call crosses a gateway, and a deep-path audit on every call | The tree is tainted |
| `financial_transaction` | Per-call and cumulative limits, an idempotency key, entry-mode approval (with Secure Payment Confirmation where available), and a deep-path audit on every call | The call exceeds the configured per-call or cumulative limit (e.g., `500.00 USD` in the example above); two approvers above the higher threshold (e.g., `5,000.00 USD` below) |
| `production_filesystem` | Allowlists on resolved paths, preview digest bound at approval and checked at dispatch; reads follow the processing domain | The call writes or deletes (entry mode for destructive calls) |
| `production_database` | Read-only database roles for reads, parsed statements with row limits and timeouts, preview digest checked at dispatch; schema changes are denied | The call writes (entry mode for destructive calls) |
| `external_sink` | No extra rule beyond egress origin pinning | The tree holds Zone 3 content and sensitive data |

A high-impact call has a durable dispatch intent in the Receipt WAL before it is sent. Approval is the condition in the table, not an extra requirement on every call in the class. Where a backend cannot enforce `expected-preview-digest`, the approval signing page discloses that gap before the approver signs.

---

## Policy Examples

Each example is one bundle. Its first comment line names the team whose namespace it is loaded under, and the loader qualifies every `@id` with that namespace.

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

The effect is the one the Registry records, and a tool with no recorded effect is read as destructive. The loader refuses a team permit that constrains neither principal, action nor resource and has no condition, or only conditions that fold to the constant `true`. It does not see through a tautology such as `context.boundary || !context.boundary`: the check catches a condition that was forgotten, and it is not a boundary.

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

A tool that the Registry gives no class is in every high-impact class, so this rule holds it too.

### Deny an External Sink When the Tree Carries Sensitive Data

From Phase 3a the platform floor holds an external-sink call for approval when the tree holds Zone 3 content **and** sensitive data (requirement POL-102). Until then nothing holds such a call unless your team writes a rule, such as the Zone 3 hold below. A team may also deny outright on sensitive data alone:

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

A per-call threshold in policy is always paired with a cumulative limit. The running total is not an attribute a policy reads. For a high-impact class the Token Service keeps it and reserves it in the same transaction as the mint, so a lost cache cannot reset it. Note that `amount_usd` above illustrates a USD-denominated tool schema: a non-USD deployment must declare its own currency-specific attribute (e.g., `amount_eur`) or pair a numeric amount with an explicit ISO 4217 `currency` attribute, otherwise `context.input has amount_usd` evaluates false and triggers the fail-closed `else true` hold.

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

The hop budget itself is not a policy: it defaults to **2** (platform ceiling **3**), travels in the delegation token as `hops_left`, and drops by one at every delegation to an agent or an agentic tool server (`agentic: true`; non-agentic tools do not spend a hop, and a tool server with missing `agentic` metadata defaults to `agentic: true`). A team can narrow who may delegate at all:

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

Policy compares values, so their types must be exact. Gate 4 validates the arguments against the pinned schema, using JSON Schema 2020-12. It then converts money and other fractional numbers to Cedar decimals with four places, or to integer minor units. An amount is never compared without its currency: either the attribute fixes it, as `amount_usd` does, or the rule must also test an ISO 4217 code. A value that cannot be converted is an error, and an error is a deny.

A policy reads two facts about each argument:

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

A value that is short or low-entropy (a boolean, a small integer, a single word) **never inherits trust** from appearing somewhere in a trusted context. This prevents an attacker from getting a Zone 3 value accepted as trusted merely because the same value exists in a Zone 1 source.

---

## Publish-Time Proofs

Every policy bundle runs **publish-time proofs** built on the Engine's own evaluation code (`tatarus-pap` over `tatarus-policy::evaluate`; full SMT solver verification is planned per [Deviation D13](kernel/deviations.md)).

### What Proofs Verify

| Property | What It Means |
|----------|--------------|
| **Floor preservation** | No team `permit` rule can ever allow a request that a platform floor `forbid` denies (`forbid` always overrides `permit` in Cedar) |
| **No unscoped permits or malformed holds** | Every team `permit` constrains principal, action, resource, or condition; every `@effect("require_approval")` `forbid` carries its own `unless { context.approved_rules.contains("<ns>::<id>") }` guard; every optional attribute read in a `forbid` is fail-closed guarded |
| **Default-deny & advisor restrict-only** | With zero matching `permit` rules the decision is deny, and no external advisor or simulated-approval re-check can turn a deny into a permit |

Note that a `permit` and a `forbid` matching the same request is **valid Cedar** — `forbid` intentionally overrides `permit` (that is how the platform floor and `@effect("require_approval")` holds work).

Proofs are computed at bundle compilation time in CI. A bundle with a failed proof cannot be signed and cannot be deployed. This catches policy defects before they reach production, not after.

### How It Works

Today, `tatarus-pap` executes deterministic publish-time proofs directly against `tatarus-policy::evaluate` (including synthetic boundary cases, missing optional attributes, and simulated-approval re-evaluation). In the full target SMT pipeline, a solver encodes the Cedar policy as constraints and searches for a counterexample — a request that would violate one of the properties. If a counterexample is found, the proof fails and the offending rules are reported.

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

TatarusGate integrates [OpenFGA](https://openfga.dev/) as its relationship store for ownership and team membership checks. Cedar itself cannot call out to external services: the **Engine** evaluates the OpenFGA check (50 ms deadline; cached answers used for read-only tools for up to 5 seconds) in conjunction with the delegation's task scope and passes the boolean result to Cedar as `context.record_in_task_scope`.

---

## Policy Deployment

### The Lifecycle

```
Author ──► Review ──► Compile ──► Prove ──► Sign ──► Shadow ──► Canary ──► Enforce
```

1. **Author.** Write Cedar rules or JSON/YAML that compiles to Cedar.
2. **Review.** Two-person review for any change that widens access. A single reviewer suffices for changes that only restrict.
3. **Compile.** The CI pipeline compiles JSON/YAML to Cedar and validates syntax.
4. **Prove.** The publish-time proof suite verifies the properties above. A failed proof blocks the pipeline.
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
| Max delegation hops | Request | Hop budget (default 2, never above platform ceiling of 3) |
| Max spend per trace | Request | Budget with explicit ISO 4217 currency (never above owning team's budget) |

**An AgentBOM states facts and makes requests. It grants nothing.** The grant comes from two security reviewers who sign the Registry entry. The effective setting is the **more restrictive** of what was requested and what was granted.

### Grant Properties

- Grants are signed by two security reviewers
- Grant version numbers **only rise** — the Engine refuses a grant older than what it holds
- A value with no valid signature is treated as the most dangerous option
- Grants cover: action class, effect, taint labels, data zone, trust tier, autonomy level, processing domain, state isolation, egress, and sandbox profile

### State Isolation Modes

Each workload Registry grant declares its `stateIsolation` mode (defaulting to the most conservative unattested reading, `shared_mutable`, when undeclared):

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
