# Policy Guide

> **Scope & verification:** Every Cedar example on this page is automatically parsed, linted, and evaluated in CI by [`docs_examples.rs`](../crates/tatarus-policy/tests/docs_examples.rs) and [`test_doc_policies.py`](../reference/tests/test_doc_policies.py). Core policy evaluation (`tatarus-policy`) and deterministic publish-time proofs (`tatarus-pap`) work today; live OPA/OpenFGA sidecars and SMT verification are **planned** ([D13](kernel/deviations.md)).
> **Prerequisite:** [Architecture](architecture.md) for the eight-gate lifecycle.

Every tool call, model route, and delegation crosses [Cedar](https://www.cedarpolicy.com/) policy outside the model loop before dispatch.

---

## Policy architecture

Authorization combines two deterministic Cedar layers and one optional restrict-only external advisor:

```mermaid
flowchart LR
    REQ["Canonical Request + Verified Attributes"] --> FLOOR["1. Platform Floor (Forbid-only · 2 Signers · Enforced)"]
    FLOOR --> TEAM["2. Team Policy (Permit / Forbid · Namespace-Scoped · Enforced)"]
    TEAM --> OPA["3. Optional OPA / Rego Advisor (Restrict-Only · Bounded)"]
    OPA --> DEC{"Final Decision"}
    DEC -->|"Permit + 0 Forbids"| ALLOW["Allow"]
    DEC -->|"Only @effect(require_approval) Forbids"| HOLD["Require Approval"]
    DEC -->|"Any Forbid, 0 Permits, or Policy Error"| DENY["Deny (policy_error on error)"]
```

| Layer | Can permit? | Can forbid / hold? | Failure behavior | Governance |
|-------|:-----------:|:------------------:|------------------|------------|
| **Platform floor** | No | Yes | Any error = `policy_error` deny | Forbid-only; 2 platform signers; team policy cannot weaken |
| **Team policy** | Yes | Yes | Any error = `policy_error` deny | Namespace-scoped; teams may raise inspection mode, only platform signers may lower it |
| **OPA / Rego advisor** *(optional)* | **Never** | Yes (deny or hold) | Timeout (5 ms local / 50 ms remote) = `503` on consulted routes | Evaluated after Cedar; cannot lift holds or grant access |

You can author Cedar directly or compile JSON/YAML into Cedar; the Engine evaluates Cedar natively.

---

## Cedar Basics for TatarusGate

Cedar defines two effects under a **default-deny** rule:

| Effect | Behavior |
|--------|----------|
| `permit` | Allows the request **only** when zero `forbid` rules match |
| `forbid` | Denies the request — always overrides every `permit` |

If zero `permit` rules match, the request is denied.

### Why TatarusGate hardens stock Cedar

Stock Cedar *skips* a policy whose condition raises a runtime error. Skipping a `permit` fails safe; skipping a `forbid` fails **open**. TatarusGate eliminates this bug class in two layers (**Enforced**, verified in [`errors_deny.rs`](../crates/tatarus-policy/tests/errors_deny.rs) and [`strict_validation.rs`](../crates/tatarus-policy/tests/strict_validation.rs)):

1. **Runtime fail-closed:** Any evaluation error becomes an immediate deny (`policy_error`) in every enforcement mode.
2. **Load-time guard enforcement:** Every `forbid` (and approval hold) must fail-closed guard every optional attribute it reads, or `tatarus-policy` rejects the bundle at lint and load.

### Writing a forbid that cannot be skipped

All principal, resource, and fixed-context attributes are required in the schema. Whenever a fact is missing from the Registry or taint store, the Engine injects the **most dangerous reading** before evaluation:

| Missing fact | Value injected by Engine |
|--------------|--------------------------|
| Tool action class | All five high-impact classes |
| Tool effect | `destructive` |
| Agent trust tier | `3` (untrusted) |
| Tree taint record | Both `untrusted_content = true` and `sensitive_data = true` |
| Argument data zone | `3` (Zone 3 untrusted) |

Tool arguments (`context.input` and `context.arg_zones`) are optional because a caller may omit them. Guard every read with `has` so an omitted argument **matches** the `forbid`:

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

**Concrete evaluation trace for `payments::refund-limit`** (verified in [`docs_examples.rs`](../crates/tatarus-policy/tests/docs_examples.rs)):

| Input (`context.input`) | Engine decision | Why |
|------------------------|-----------------|-----|
| `{ "amount_usd": decimal("499.9900") }` | `Allow` | Within limit (assuming a matching `permit`) |
| `{ "amount_usd": decimal("500.0001") }` | `Deny (payments::refund-limit)` | Exceeds limit |
| `{}` (argument omitted) | `Deny (payments::refund-limit)` | `else true` forces missing value to restrict |
| `{ "amount_usd": "1.0000" }` (wrong type) | `Deny (policy_error)` | Schema rejects wrong type before any rule runs |

**Accepted vs. refused optional-attribute guard forms** in `forbid` / approval rules:

| Pattern | Clause | Loader verdict | Why |
|---------|--------|----------------|-----|
| `if context.input has x then <cond> else true` (may join with `&&` / `\|\|`) | `when` | **Accepted** | Missing `x` evaluates to `true` (restricts) |
| `!(if context.input has x then <cond> else false)` | `when` | **Accepted** | Missing `x` evaluates to `!false = true` |
| `!(context.input has x)` | `when` | **Accepted** | Explicitly matches absence |
| `if context.input has x then <cond> else false` or `context.input has x && <cond>` | `unless` | **Accepted** | Missing `x` fails to exempt the `forbid` |
| `context.input has x && <cond>` or `(context.input has x && <cond>) \|\| <other>` | `when` | **Refused** | Fails open when `x` is omitted |
| `if context.input has x then <cond> else <other>` or `!(if … else true)` | `when` | **Refused** | Fails open when `x` is omitted and `<other>` is false |
| `!(context.input has x) \|\| <cond>` or `(has x && <cond>) \|\| !(has x)` | `when` | **Refused** | Validator rejects unguarded branch / loader avoids solver dependence |
| `has` on an undeclared attribute (e.g., typo `context.input.amuont_usd`) | Any | **Refused** | Prevents silent always-false `has` traps; fix spelling or add to schema |
| `context.input.a == context.input.b` (also `!=`, `contains`, `containsAll`, `containsAny`) where `a` or `b` is a record declared with an optional member, or holds one | Any, in every rule (`permit` included) | **Refused** | Records are equal when their attributes are, so omitting an optional member changes the comparison without a `has` test; compare attributes instead (`context.input.a.account == context.input.b.account`) |

For `permit` rules, invert the rule so a missing value never grants: `when { if context.input has x then <allowed> else false }`.

---

### How a rule asks for approval

Cedar returns only allow or deny. To hold a call for human approval, write a `forbid` annotated with `@effect("require_approval")` and an `unless` clause checking `context.approved_rules` for that exact rule ID:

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

| Annotation / clause | Rules & invariants |
|---------------------|--------------------|
| `@id("<name>")` | Loader qualifies to `<namespace>::<name>`; must be unique |
| `@effect("require_approval")` | Engine reports a deny caused **solely** by such rules as `RequireApproval` |
| `unless { context.approved_rules.contains("<ns>::<id>") }` | Mandatory; loader rejects missing clause or reads of any other rule's approval |
| `@approvers("self" \| "group:<name>")` | Groups must pair with `@rota("<name>")`; `"self"` permits the delegating user |
| `@approver_count("2")` | Requires a group and two distinct people; forces code-entry mode |
| `@code_mode("compare" \| "entry")` | Financial, destructive, and two-approver holds always force `entry` regardless of annotation |

**Evaluation invariants:**
- A call must satisfy **every** hold across platform floor, team policy, and advisor; each WebAuthn approval unlocks only its own rule.
- Only verified Token Service assertions populate `context.approved_rules` — team policy cannot inject them.
- Before opening a ticket, the Engine re-evaluates assuming all holds pass; if any hard `forbid` still denies, it denies immediately without paging approvers.
- Every bundle declares `annotationSemantics`; the Engine rejects unsupported versions.

---

### The TatarusGate Policy Model

| Cedar entity | TatarusGate mapping |
|--------------|---------------------|
| **Principal** | `Tatarus::Agent` — current actor SPIFFE ID (delegating human is `context.sub`) |
| **Action** | `Tatarus::Action::"tools/call"` or `Tatarus::Action::"tools/list"` *(model routes, delegation, and memory actions are not in the base schema yet)* |
| **Resource** | `Tatarus::Tool`, named `<backend>/<tool>` from the Registry |

Cross-namespace calls require authorization from **both** namespaces: the caller's team permits its agent, and the tool owner's team permits access to its tool.

All 28 base-schema attributes below are required (only members inside `input` and `arg_zones` are optional):

```text
principal.namespace             // String, from the SPIFFE ID: decides which team's policy applies
principal.trust_domain          // String
principal.entry                 // String: the actor's Registry entry
principal.trust_tier            // Long 0-3: granted tier of the caller
principal.autonomy_level        // Long 1-5: granted level of the caller
resource.namespace              // String: the team that owns the tool's backend
resource.backend                // String: the Registry entry of the tool server
resource.audience               // String, the exact signed backend URI, empty in a simulation with no dispatch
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
context.record_in_task_scope    // Bool, record membership and a verified relationship
context.task_grant_digest       // String, the signed task grant digest or the empty string
context.task_grant_clauses      // Set<String>, matching clauses as canonical JSON
context.task_grant_covered      // Bool, all applicable task bounds hold
context.mode                    // String: gateway | boundary_sidecar | cooperative_sidecar | middleware | tool_hook
context.boundary                // Bool: the agent cannot route around the enforcement point
context.high_assurance          // Bool: the route runs in high-assurance mode
context.hops_left               // Long: delegations to an agent the tree may still make
context.key_custody             // String: hardware | evaluation
context.approved_rules          // Set<String>: rules with a verified approval; read only in an approval clause
```

The base schema leaves `input` and `arg_zones` empty; deployments extend them per tool. Examples below assume:

```text
input: { amount_usd?: decimal, query?: String },
arg_zones: { amount_usd?: Long, query?: Long },
```

---

## The platform floor

The `outside-task-needs-approval` rule holds every write outside the task's signed grant.
A read can proceed without a grant, but must respect any matching restrictions. A clause
names a backend and tool or an action class. Every matching clause must hold on the
canonical argument values. Every supplied write argument must be named. A grant can
explicitly mark an unconstrained field as `unbounded`. A trusted zone cannot add a
recipient to the signed set.
The Engine checks the Registry snapshot, actor, subject, tree and validity interval on
each use. An approval releases the exact held call and leaves future bounds unchanged.

For a record-bearing write, including any `internal_record` write, declare
`record_argument` in the signed Registry and
configure the Engine's `RecordCheck`. The grant must cover that argument and the subject
must have a relationship to the record. A missing relationship cannot be approved away.
A `max_minor_units` clause requires a shared `GrantCounter` that atomically charges all
matching windows before an authorization is released. A single-host installation can use
`GrantJournal` under a protected, durable directory shared by every local Engine.
Keep its files through the grant deadline. Multi-host installations need a transactional
counter shared across hosts. Missing counter data or an unavailable counter holds the call.

Forbid-only rules shipped with every deployment (**Enforced**, no audit mode, two hardware-token signers required to update, verified in [`shipped_floor.rs`](../crates/tatarus-policy/tests/shipped_floor.rs)):

| Floor invariant | Enforced rule |
|-----------------|---------------|
| **Authentication** | Forbid any request without verified identity |
| **Delegation tokens** | Forbid cross-hop calls lacking a valid, unexpired, single-audience, key-bound token |
| **Default deny** | Contains zero `permit` rules; unmatched calls deny |
| **Tool pins** | Forbid calls whose definition digest disagrees with the Registry pin |
| **Revocation** | Forbid revoked identity, tree, user, tool, or tenant |
| **Receipts & WAL** | Forbid decisions without signed receipts, and high-impact dispatches without durable Receipt WAL intent |
| **Errors deny** | Forbid any call whose evaluation raises an error |

Publishing requires two hardware-token signatures, publish-time proofs, and controller verification. Missing or expired signatures are rejected with no override.

---

## Action classes and high-impact controls

Every tool's **action class** and **effect** come from its reviewer-signed Registry grant — never from the MCP server's self-declared annotations.

An action is **high-impact** if it carries any of the five classes below (missing class = all five; multiple classes = union of safeguards; `internal_record` is not high-impact). Every high-impact call writes durable intent to the Receipt WAL before dispatch.

| Action class | Examples | Always enforced | Requires human approval when |
|--------------|----------|-----------------|------------------------------|
| `code_execution` | Shells, interpreters, sandboxes | Sandbox (via gateway) + deep-path audit on every call; operation templates for high-impact variants | Tree is tainted |
| `financial_transaction` | Transfers, invoices, trades | Per-call & cumulative limits, idempotency key, entry-mode approval (or SPC), deep-path audit on every call | Exceeds per-call or cumulative limit (e.g., `500.00 USD`); two approvers above higher tier (e.g., `5,000.00 USD`) |
| `production_filesystem` | File mutations, infra files | Resolved-path allowlists, preview digest bound in approval & verified at dispatch (`expected-preview-digest`) | Writes or deletes (entry mode for destructive calls) |
| `production_database` | SQL queries/mutations | Read-only roles for reads, parsed statements with row/time caps, preview digest check at dispatch; DDL denied | Writes (entry mode for destructive calls) |
| `external_sink` | Email, Slack, webhooks, external APIs | Egress origin pinning | Tree holds Zone 3 content **and** `sensitive_data` (teams may deny on `sensitive_data` alone) |

If a backend cannot enforce `expected-preview-digest` at commit, the Approval Verifier signing page discloses that gap explicitly.

---

## Verified policy examples

Each block below is a complete single-namespace bundle tested by `cargo test -p tatarus-policy --test docs_examples`.

### 1. Allow one agent to call a read-only tool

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

*Note:* Missing Registry `effect` reads as `destructive` (denied). The loader catches unscoped unconditional permits, though it cannot detect every tautology (e.g., `context.hops_left >= 0`) — always write a negative test proving unauthorized calls deny.

### 2. Hold every financial tool call for approval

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

### 3. Block external sinks when the tree carries sensitive data

*(From Phase 3a, the floor holds external sinks on Zone 3 + `sensitive_data`; this stricter team rule denies on `sensitive_data` alone, including unknown/missing taint records.)*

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

### 4. Require two approvers above a higher monetary threshold

Compare money strictly as 4-place Cedar `decimal` or integer minor units with explicit currency — never IEEE-754 floats. Pair per-call thresholds with cumulative Token Service limits (transactional in PostgreSQL so cache loss never resets them).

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

### 5. Hold external sinks whenever Zone 3 content has entered the tree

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

### 6. Prevent partner and untrusted agents from delegating

The hop budget defaults to **2** (ceiling **3**), travels as `hops_left`, and decrements only when calling an agent or a tool server marked `agentic: true` (plain tools and models do not spend a hop; omitted `agentic` defaults to `true`).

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

---

## Typed values, argument provenance, and record scope

Gate 4 validates arguments against the pinned JSON Schema subset ([D5](kernel/deviations.md)) and converts money to 4-place Cedar decimals or minor units (unconvertible values fail closed as `policy_error`). Every argument exposes:

- **Typed value:** `context.input.<name>`
- **Origin zone:** `context.arg_zones.<name>` (`1`, `2`, or `3`; missing zone defaults to `3`; invalid zone or orphaned zone key = `policy_error` deny)

Short or low-entropy values (booleans, small integers, single words) **never inherit trust** from appearing in a trusted context.

### 7. Block SQL statements originating from Zone 3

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

### 8. Enforce record-level ownership and task scope

For record writes, declare `record_argument` on the Registry tool and supply a `RecordCheck` to the Engine. The Engine combines the authenticated user’s relationship to the exact record with the record bound in the signed task grant. A missing relationship, missing argument or an out-of-scope record stops the write. Cedar reads the result as `context.record_in_task_scope`.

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

---

## Publish-time proofs and rollout lifecycle

Before signing, `tatarus-pap` runs deterministic publish-time proofs over `tatarus-policy::evaluate` plus structural floor subsumption ([`proofs_and_lint.rs`](../crates/tatarus-pap/tests/proofs_and_lint.rs), [`RC-8`](release-contract.md#rc-8-the-floor-check-is-probes-and-structural-subsumption); full SMT solver is planned per [D13](kernel/deviations.md)):

| Verified property | Guarantee |
|-------------------|-----------|
| **Floor preservation** | No team `permit` can override a platform floor `forbid`, and a new floor must structurally subsume the previous floor unless an explicit two-signer `floor_exceptions` entry is recorded |
| **No unscoped permits or malformed holds** | Rejects broad unscoped `permit`s, unguarded optional reads in `forbid`s, and `@effect("require_approval")` rules missing their self-scoped `unless` clause |
| **Default-deny & restrict-only advisor** | Zero matching permits always deny; neither OPA nor simulated approvals can convert a hard deny into a permit |

**A floor rule that can fail is kept as it is.** The Engine denies a call when a rule raises an error, so such a rule also stops calls that it does not match. A condition can fail when it:

- uses `+`, `-`, `*` or negation, which can overflow;
- calls a function or builds a value that the check does not know, such as `ip`, `datetime` (`offset`, `durationSince` and `toDate` can overflow) or a record literal;
- reads an attribute or a tag of anything but `principal`, `resource` or `context`, such as `Tatarus::Agent::"a".trust_tier`.

The new floor must hold such a rule with the same conditions, in the same order, in a scope at least as wide. Any other change to its conditions needs the two-signer exception, a stricter one included. A rollback lists such a change in its exceptions. No rule of the shipped floor can fail ([limit PAP-1](kernel/known-limits.md#tatarus-pap)).

```mermaid
flowchart LR
    A["1. Author"] --> B["2. Review (2-person widen)"]
    B --> C["3. Compile & Lint"]
    C --> D["4. Prove (tatarus-pap)"]
    D --> E["5. Sign (2 Distinct Signers)"]
    E --> F["6. Shadow Eval"]
    F --> G["7. Canary (Auto-Rollback)"]
    G --> H["8. Enforce"]
```

- **Monotonic signed bundles:** Controllers verify two distinct signers against pinned roots (`tatarusctl policy verify`) and refuse older versions. Rolling back re-signs the last-good bundle under a strictly higher version (`tatarusctl policy rollback`).
- **Staged enforcement:** Tunable controls roll `off → 2-week audit → enforce`; foundations (auth, tokens, default deny, pins, revocation, receipts, WAL) always enforce from request 1.

---

## External policy advisor (OPA / Rego)

Evaluated **after** Cedar for graph-heavy Rego logic, legacy migration, or bounded external lookups (deadlines: `5 ms` local / `50 ms` remote; timeout returns `503` on consulted routes). `deny` refuses and `require_approval` adds holds; `allow` simply records no objection and never grants permission or clears a hold.

---

## Registry grants, state isolation, trust tiers, and autonomy

Every agent, tool, model, and MCP server enters the Registry via a signed CycloneDX 1.7 **AgentBOM** (DSSE envelope). **An AgentBOM states facts and makes requests; it grants nothing.** Two security reviewers sign every grant, versions strictly increase, missing signatures evaluate as most dangerous, and the effective setting is always the stricter of requested and granted.

| AgentBOM field | Kind | Effective gateway control |
|----------------|------|---------------------------|
| **Workload SPIFFE ID** | Fact (prefix-checked) | mTLS pin + Cedar principal |
| **Per-tool definition digest** | Fact | Gate 4 JCS tool pin |
| **Trust tier (`0`–`3`)** | Request | Enforcement pool, taint, fast-path policy |
| **Autonomy level (`L1`–`L5`)** | Request | Permitted action/effect envelope |
| **Declared egress domains** | Request | Sandbox egress allowlist (post-review) |
| **Max delegation hops** | Request | Hop budget (default 2, ceiling 3) |
| **Max spend per trace** | Request | ISO 4217 currency budget (capped by team budget) |

### State isolation modes

Each agent and MCP server must declare `stateIsolation` in its signed Registry entry; omission defaults to `shared_mutable`:

| Mode | Isolation boundary | Security rule |
|------|--------------------|---------------|
| `per_txn_pod` | Dedicated pod per delegation tree (`txn`) | Strongest workload boundary; stops cross-tree state mixing even if compromised |
| `single_user` | One human user per workload instance | Prevents cross-user mixing; same-user trees share workload state |
| `per_request` | Declared stateless per request | Code-level claim; compromised process can still mix state |
| `shared_mutable` | Multi-user shared state *(default if omitted)* | Taint propagates across co-resident trees; **high-impact routes refuse multi-user `shared_mutable` workloads unless workload isolation is attested** |

### Trust Tiers

| Tier | Classification | Consequences |
|------|---------------|--------------|
| **0** | Internal | Scanner findings alert; served from internal enforcement pool |
| **1** | Internal | Same pool and scanner handling as Tier 0 |
| **2** | Partner | Default for `remote_saas_mcp`; returns are Zone 3, trees start tainted, fast-path miss = `503`, scanner findings hold for approval |
| **3** | Untrusted | Same Zone 3/taint/503/scanner rules as Tier 2; review expiry quarantines immediately |

### Autonomy Levels

**Autonomy** (decision latitude without asking — governed by approval gates and escalation rules) is distinct from **agency** (tool/credential blast radius — governed by Cedar allowlists, sandboxes, and egress). A low-autonomy agent with unrestricted shell or database write access is still a high-agency risk.

| Level | Permitted scope | Hard constraints |
|-------|----------------|------------------|
| **L1** | Read-only tools | Zero writes |
| **L2** | Read-only tools | Zero writes |
| **L3** | In-scope additive writes | Ownership & task scope verified via relationship store |
| **L4** | May request destructive actions | Destructive actions always require approval |
| **L5** | May request destructive actions | Destructive actions always require approval |

*Note:* Autonomy drifts in production whenever a team adds a tool, expands scopes, or changes orchestration logic. Any such change must trigger an Agent Card update and two-reviewer Registry grant re-approval, not just initial launch review.

---

*Related: [Architecture](architecture.md) · [Security Model](security-model.md) · [Deployment Guide](deployment.md) · [Compliance](compliance.md)*
