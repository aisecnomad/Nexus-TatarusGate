# Policy Guide

How to write, verify, and deploy authorization policies in TatarusGate.

> **Status: design.** No Engine, schema or `tatarusctl` has been released. The attribute names and rule IDs in the examples are illustrative: the policy schema is fixed in the policy phase of the [roadmap](roadmap.md). The rules for *how* a policy must be written (guards, the approval annotation, typed money) come from the specification and are fixed now. Every Cedar example on this page parses under Cedar 4, and every `forbid` example was checked to still deny when the attributes it reads are missing.

TatarusGate uses [Cedar](https://www.cedarpolicy.com/) as its policy language. Every tool call, model route, and delegation request is evaluated against Cedar policy before it proceeds. This guide covers the policy architecture, practical examples, and the deployment lifecycle.

> **Prerequisite reading:** [Architecture](architecture.md) for the eight-gate lifecycle and the Engine's role in it.

---

## Policy Architecture

Authorization in TatarusGate has two layers and one external advisor.

```
┌──────────────────────────────────────────────┐
│            Platform Floor                     │
│  (forbid-only · two signers · locked)        │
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

**Platform floor.** Cedar `forbid` policies plus CEL require rules on the route, locked at the gateway level. Publishing it requires two signers. Team policy can narrow it and can never weaken it. A plain floor `forbid` that matches is a deny that nothing later can lift.

The floor is not where authentication, token checks, tool pins, revocation or receipts are enforced. Those are [foundations](#staged-enforcement): the enforcement point and the Engine apply them in code at their own gates, before and after policy runs, and no policy can switch them off.

**Team policy.** Permit and forbid rules scoped to a team's namespace. This is where most day-to-day authorization decisions live — which agents can call which tools, under what conditions, with what approvals. A team can raise a route's inspection mode; only the platform signers can lower it.

**External policy advisor (OPA/Rego).** An optional service for teams that already hold policy in OPA. The Engine sends it the same decision input it evaluates itself, and it answers allow, deny or require approval. It can **only restrict**: an allow means only that it has no objection, and it can never turn a Cedar deny into a permit. If the advisor is down or misses its deadline, routes that consult it return 503; other routes continue.

### How Rules Reach the Engine

You can author policy in Cedar directly, or write rules in JSON/YAML that compile to Cedar. Either way, the Engine evaluates Cedar. The Cedar that runs is what gets verified. The compiler qualifies every rule ID with the team's namespace, and for every optional attribute that a restricting rule reads it emits the guarded form described under [Writing a forbid that cannot be skipped](#writing-a-forbid-that-cannot-be-skipped).

---

## Cedar Basics for TatarusGate

Cedar has two policy effects and a default:

| Effect | Meaning |
|--------|---------|
| `permit` | Allow the request if no `forbid` matches |
| `forbid` | Deny the request — overrides any `permit` |
| Default deny | If no `permit` matches, the request is denied |

**Evaluation rule:** a request is allowed only if at least one `permit` matches and **zero** `forbid` policies match.

**Errors.** Stock Cedar *skips* a policy whose condition raises an error, such as reading an attribute that is absent. For a `permit` that is safe: the permit does not apply. For a `forbid` it is not: the rule silently stops forbidding and the request can be allowed. TatarusGate closes this in two independent ways, and a policy author is responsible for the second:

1. **The Engine treats any error as a deny.** Any failure to build the request, load an entity or evaluate a policy ends in a deny with the reason `policy_error`, in every enforcement mode. The Engine does not rely on Cedar's own handling of a missing value.
2. **Every `forbid` guards every optional attribute it reads**, so that it never raises the error in the first place. A bundle with an unguarded `forbid` fails its publish-time proof and cannot be signed.

### Writing a forbid that cannot be skipped

Guard each optional attribute with `has`, and make the missing case match:

```cedar
// Illustrative. The amount is in integer minor units and the attribute name fixes the currency.
@id("example/guarded-forbid")
forbid (principal, action == Action::"tool_call", resource)
when {
    if context has amount_usd_cents
    then context.amount_usd_cents > 50000
    else true
};
```

Three rules follow from the specification:

- **A missing value restricts.** The `else` branch of a restricting rule is `true`. A rule that reads a value it cannot find must hold or deny, not pass.
- **No `||` guards.** A guard written as `!(context has x) || context.x > 1` is rejected by the validator. Use `if … then … else true`, or `unless { context has x && <the safe case> }`.
- **Guards cover absence, not type.** A value of the wrong type is rejected against the schema before policy runs, and if one still reaches a condition the Engine's error-is-a-deny rule applies. Where the language allows it, write the safe case as the thing to prove (`context.flag == false`), so that a value of the wrong type also restricts.

### How a rule asks for approval

Cedar answers only allow or deny. A rule that needs approval is written as a `forbid` carrying the annotation `@effect("require_approval")`. Its condition stops matching once a verified approval **for that rule** is in the request context. The Engine reports a deny caused only by such rules as *require approval*.

```cedar
// Illustrative attribute names.
@id("payments/refunds-need-approval")
@effect("require_approval")
forbid (principal, action == Action::"tool_call", resource == Tool::"payments/issue_refund")
unless {
    context has approved_rules &&
    context.approved_rules.contains("payments/refunds-need-approval")
};
```

- Approval is given per rule. One rule's approval never lifts another, and a request needs every hold that applies to it, from the floor, team policy and the advisor.
- Approval facts enter the context only from an assertion the Engine has verified. A team policy cannot set them.
- Before it opens an approval, the Engine evaluates the request again as if every hold were satisfied. If the answer would still be a deny, it denies at once, so nobody is asked in vain.
- The reading of the annotation is TatarusGate's own. Every bundle names its `annotationSemantics` version, and an Engine refuses a bundle whose version it does not implement.

Stock Cedar does not do that by itself. A policy whose condition errors is skipped, and a skipped `forbid` does not forbid. If any `permit` still matches, the decision is **Allow**. Every example below is written so the restrictive outcome is a condition that evaluates to `true`, including when the optional attribute is absent. The Engine also denies when evaluation reports an error. Both are required: a guarded condition, and deny-on-error. Do not write `||` as a guard. When its left side is false, Cedar evaluates the right side, so `context has approval || context.approval.status == "approved"` errors on a missing record.

### The TatarusGate Policy Model

Cedar's `principal`, `action`, `resource` triple maps to TatarusGate as follows:

| Cedar Concept | TatarusGate Mapping |
|--------------|---------------------|
| **Principal** | The actor chain: the user (`sub`), the agent (SPIFFE ID), and the delegation path that led here |
| **Action** | The operation: `Action::"tool_call"`, `Action::"model_route"`, `Action::"delegation"`, `Action::"memory_read"`, `Action::"memory_write"` |
| **Resource** | The target: the backend, its Registry entry, the specific tool, and its action class |

The Engine also exposes **context** attributes for conditions. The list below is illustrative, not a schema. It is used by the examples on this page, and the real names are fixed with the policy schema.

```
context.taint.untrusted_content    // bool — tree has touched Zone 3
context.taint.sensitive_data       // bool — tree carries sensitive data
context.delegation.hop_count       // int — current hop depth
context.delegation.hop_budget      // int — remaining hops
context.cost.currency              // string — ISO 4217 code. A cap names one currency
context.cost.accumulated_minor     // long — spend so far, in integer minor units
context.cost.this_call_minor       // long — this call, in integer minor units
context.action_class               // string — from the Registry entry
principal.trust_tier               // long 0-3 — granted tier of the caller
principal.autonomy_level           // long 1-5 — granted level of the caller
context.enforcement_mode           // string — gateway|sidecar|middleware|hook
context.approved_rules             // set of rule IDs with an approval the Engine has verified
context.record_in_task_scope       // bool — result of the Engine's relationship check
context.arguments                  // record — each argument's value, zone and provenance
context.inspection.fast_path       // string — pass|flag|skip
context.inspection.deep_path       // string — pass|flag|skip|pending
```

---

## The Platform Floor

The platform floor is a set of Cedar `forbid` policies, plus CEL require rules evaluated in the proxy, that no team can weaken. It is locked at the gateway level and needs two signers to change. TatarusGate enforces the lock itself, because upstream's own merge lets a more specific policy override a broader one, and its CEL deny rules fail open on an evaluation error.

### What the Floor Holds

The floor contains only `forbid` policies: plain forbids, which deny, and forbids annotated `@effect("require_approval")`, which hold a call for approval. It has no `permit`, so a request that no team policy permits is denied. Holds can also sit in team policy or in the advisor's answer, and a request needs every one that applies.

The specification states one floor rule outright: the floor requires approver **entry mode**, where the approver enters the values instead of confirming displayed ones, for every financial transaction, every destructive call and every call that needs a second approver. The approval conditions of the high-impact [action classes](#action-classes) apply on every route and cannot be weakened by a team. The complete floor rule set is fixed with the policy schema.

### What the Floor Is Not

The following are not Cedar rules and are not part of any bundle. They are enforced in code at the gates, have no audit mode, and apply from the first request:

| Foundation | Where it is enforced |
|------------|----------------------|
| Authentication, and delegation token checks (signature, expiry, audience, key binding) | Enforcement point, before policy runs |
| Tool pin checks | Engine, before policy runs |
| Revocation | Enforcement point and Engine |
| Default deny | Cedar itself: no matching `permit` is a deny. A route with no policy denies |
| An error is a deny | Engine: reason `policy_error`, in every mode |
| Signed receipts, and the Receipt WAL intent before a high-impact dispatch | Enforcement point and receipt path, after the decision |

### Signing the Floor

The platform floor is a signed policy bundle. Publishing it requires:

1. Two distinct signers, signing with their own hardware tokens
2. The publish-time proofs (see [Publish-Time Proofs](#publish-time-proofs))

A platform bundle with fewer than two valid signatures or a failed proof is rejected. The specification does not define a separate signing rule for team bundles.

---

## Action Classes

Every tool in the Registry carries an **action class** that determines policy treatment. The class is set by the security reviewers who sign the grant — never by the tool's own metadata.

| Action class | Examples | Always applied | Needs approval when |
|--------------|----------|----------------|---------------------|
| `code_execution` | Shell, interpreters, build and CI jobs, generated code | Reached through a gateway, runs only in a sandbox, with a deep-path audit on every call whatever the route's mode. Command parsing is advice; the sandbox is the boundary | The tree is tainted |
| `financial_transaction` | Payments, refunds, transfers, orders | Limits per call and cumulative limits per user, agent and time window. An idempotency key is required. Deep-path audit on every call | The call is above the limit. Two approvers above a higher one |
| `production_filesystem` | Reads and writes on production hosts and stores | Allowlists checked on resolved paths | The call writes or deletes |
| `production_database` | Queries and changes on production databases | Read-only database roles for reads. Statements are parsed, with row limits and timeouts. Schema changes are denied | The call writes |
| `external_sink` | Email, chat, webhooks, uploads, external models and partner agents | No extra rule | The tree holds Zone 3 content and sensitive data |

These five classes are the **high-impact** classes. A sixth, `internal_record`, covers ordinary writes to internal business records, such as a note on a ticket. It is not high-impact; the taint rules decide when such a write needs approval.

A tool with no class is treated as the most dangerous one. A tool that falls in more than one class is registered under each and carries the safeguards of every class it falls in. Policy reads the class approved in the Registry, never a live hint from the tool server such as `readOnlyHint`.

Within a class the effect also matters. Read-only calls run when team policy permits. Additive writes run for agents at autonomy L3 and above, inside record-ownership checks. Destructive calls always need approval, and only agents at L4 or L5 may ask.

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

Attribute names are illustrative. The guard and annotation patterns are the ones a real bundle must use.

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

A `permit` whose condition cannot be evaluated does not apply, so a permit fails closed without help. The `has` guard is still good practice: it keeps the Engine from reporting a `policy_error` for an ordinary missing value.

### Require Approval for Every Financial Tool Call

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

### Deny an External Sink When the Tree Carries Sensitive Data

The floor holds an external-sink call for approval when the tree holds Zone 3 content **and** sensitive data. A team may go further and deny outright on sensitive data alone:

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

### Cap Spend per Delegation Tree

Money is compared as a Cedar decimal with four places or as integer minor units, never as a float, and never without its currency. Here the attribute names fix the currency and the unit.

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

A per-call threshold in policy is always paired with a cumulative limit. For a high-impact class the running total is kept by the Token Service and reserved with the mint, so the figure in context cannot be reset by a lost cache.

### Require Approval When Zone 3 Content Reaches an External Sink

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

### Limit Delegation Depth for Partner and Untrusted Agents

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

Policy compares values, so their types must be exact. Gate 4 validates the arguments against the pinned schema, using JSON Schema 2020-12. It then converts money and other fractional numbers to Cedar decimals with four places, or to integer minor units. An amount is never compared without its currency: either the attribute fixes it, as `amount_usd` does, or the rule must also test an ISO 4217 code. A value that cannot be converted is an error, and an error is a deny.

Each argument carries:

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

For tools that operate on records (database rows, documents), the **Engine** runs the relationship check against the relationship store. Cedar cannot call out to a store, and no policy does. When a delegation starts from named records, such as one ticket, that set is stored on the transaction record and can only shrink. The check requires both the user's relationship to the record and the record's membership of that set. Policy reads the result as `context.record_in_task_scope`:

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

Cedar policies can be analysed mechanically, which is the reason the floor is written in Cedar. The policy administration point runs Cedar's open-source analysis tooling, which rests on an SMT solver, and refuses to sign a bundle unless three properties hold.

### What Proofs Verify

| Property | What it rules out | Proved for |
|----------|-------------------|------------|
| Every team policy is confined to the team's own principals and resources | A permit that reaches another team's agents or tools | Every bundle |
| Every request the previous floor denied or held is still denied or held by the new floor, unless both signers name the exception | A floor change that quietly weakens the floor | Every floor change |
| No forbid can be skipped: each one guards every optional attribute it reads | A rule that fails open on a missing value | Every bundle |

Forbid always beats permit in Cedar, so a team permit can never override a floor forbid. The proofs cover what that rule alone does not. The advisor is outside the proof and does not need to be inside it, because it cannot grant.

The publish-time checker, the CI scenarios and the running Engine link the same evaluation library, so a proof about one is a proof about the others. The policy scenarios run on every change to a bundle or to the library, together with three known-bad patterns: an operator that does not parse, a forbid that reads an optional attribute without a guard, and a guard written with `||`.

### How It Works

The solver encodes the policies as constraints and searches for a counterexample: a request that would violate one of the properties. If none exists, the property holds for all inputs. If one is found, the bundle is not signed and the offending rules are reported.

---

## The External Policy Advisor (OPA)

For teams migrating from OPA/Rego or needing complex data-driven queries, TatarusGate supports an external policy advisor.

### Integration Model

- The advisor runs on the same host or as a remote service
- It is consulted **after** Cedar, and only on a request that Cedar would let through
- It answers allow, deny or require approval. An allow is "no objection" and never a permit
- A team that keeps its rules in Rego writes one scoped Cedar permit for its routes and does its restricting in Rego
- **Deadlines:** 5 ms for an advisor on the same host, at most 50 ms for a remote one. A miss is a 503
- An answer that arrives but cannot be used is a deny with the reason `policy_error`: one that does not parse, one outside those three, or a require-approval that names no rule

### When to Use It

| Use Case | Why OPA |
|----------|---------|
| Legacy policy migration | Existing Rego policies run alongside Cedar during transition |
| External data sources | OPA can pull from external APIs within its deadline |

### The Relationship Store

An optional relationship store ([OpenFGA](https://openfga.dev/)) answers ownership and membership questions. The Engine calls it as its own evaluation step, after Cedar and the advisor, and puts the result in the context as `context.record_in_task_scope`. Policy never calls the store. See [Record-Level Checks](#record-level-checks).

---

## Policy Deployment

### The Lifecycle

```
Author ──► Lint ──► Prove ──► Test ──► Sign ──► Shadow ──► Canary ──► Publish
```

1. **Author.** Write Cedar, or JSON/YAML rules that compile to Cedar.
2. **Lint.** Validation against the strict schema. Lint also reports a rule that can never match and a permit that a forbid always overrides.
3. **Prove.** The three properties above. A failed proof blocks signing.
4. **Test.** Unit tests against recorded requests.
5. **Sign.** The platform bundle needs two signers.
6. **Shadow.** The new bundle is evaluated on live traffic without deciding. Shadow evaluation lists every recorded request whose decision would change.
7. **Canary.** The new bundle decides for a portion of traffic, with automatic rollback if denials or errors jump. The specification does not fix a canary size or duration.
8. **Publish.** A bundle is published only after its canary has passed, and every Engine must then run it within the rollout window.

### Signed Bundles

Policy bundles are signed artifacts, and an Engine verifies a bundle before it loads it. A bundle with an invalid or missing signature is rejected, and an Engine **never accepts a version older than the one it holds**, which stops an attacker who controls the distribution path from replaying a weaker policy. Rolling back is therefore a forward step: the specified `tatarusctl policy rollback` restores the last good bundle by signing its content again under a higher version number.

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
