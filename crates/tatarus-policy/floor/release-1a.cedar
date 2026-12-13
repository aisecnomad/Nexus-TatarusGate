// The platform floor that ships with Release 1a (ADR 0027, Decision 1).
//
// Forbids and holds only; there is no permit here, so nothing is allowed
// unless a team bundle permits it, and a team bundle can narrow what is
// below but never widen it (Cedar: forbid beats permit). Every rule reads
// the base schema alone, so the floor validates against every deployment
// schema, however the deployment types its arguments.
//
// A change to this file is a floor change: it needs two policy signers,
// the publish-time proofs, and an explicit exception for every rule that
// becomes weaker (tatarus-pap, POL-062).

// Release 1a is the gateway mode only. The sidecar, middleware and hook
// modes are experimental until the path is qualified, so a call that
// reaches the Engine from one of them is refused, whatever else holds.
@id("gateway-mode-only")
forbid (principal, action, resource)
when { context.mode != "gateway" };

// Release 1a has no sandbox, so no code is executed on its behalf. The
// specification admits code execution only inside a sandbox with a deep-path
// audit, and neither ships with this release.
@id("no-code-execution")
forbid (principal, action, resource)
when { resource.classes.contains("code_execution") };

// A high-impact call needs root keys in hardware custody. The software key
// store is labelled for evaluation, and the platform refuses high-impact
// calls on it.
@id("high-impact-needs-hardware-keys")
forbid (principal, action, resource)
when { resource.high_impact && context.key_custody != "hardware" };

// A high-impact call needs the high-assurance exchange proof: the agent
// signed its exchange with its workload key and the Token Service verified
// it, so a captured bearer credential cannot be replayed into such a call.
@id("high-impact-needs-high-assurance")
forbid (principal, action, resource)
when { resource.high_impact && !context.high_assurance };

// Every financial transaction is held for a person who types the code
// (entry mode), whatever its amount. A team bundle may add a second
// approver or a group; it cannot remove the hold.
@id("financial-transaction-needs-approval")
@effect("require_approval")
@approvers("self")
@code_mode("entry")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when { resource.classes.contains("financial_transaction") }
unless { context.approved_rules.contains("platform::financial-transaction-needs-approval") };

// Every destructive call is held the same way.
@id("destructive-needs-approval")
@effect("require_approval")
@approvers("self")
@code_mode("entry")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when { resource.effect == "destructive" }
unless { context.approved_rules.contains("platform::destructive-needs-approval") };

// A write to a production database or filesystem is held the same way.
// A read of either is not held by the floor.
@id("production-write-needs-approval")
@effect("require_approval")
@approvers("self")
@code_mode("entry")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when {
    (resource.classes.contains("production_database") ||
     resource.classes.contains("production_filesystem")) &&
    resource.effect != "read_only"
}
unless { context.approved_rules.contains("platform::production-write-needs-approval") };

// The static taint floor (POL-102): a call to an external sink is held when
// the tree holds sensitive data and has taken in untrusted content. Release
// 1a has no live taint, so the tree's flags are assumed, which makes every
// sink call on every tree a held call. That is what ADR 0027 states for this
// release. A clean, known tree is not held by this rule.
@id("tainted-sink-needs-approval")
@effect("require_approval")
@approvers("self")
@code_mode("entry")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when {
    resource.classes.contains("external_sink") &&
    context.tree.sensitive_data &&
    (context.tree.untrusted_content || context.tree.assumed)
}
unless { context.approved_rules.contains("platform::tainted-sink-needs-approval") };

// A write outside this task's authority needs an approval of this exact call.
// A read needs no grant, but it cannot violate a matching bound.
@id("outside-task-needs-approval")
@effect("require_approval")
@approvers("self")
@code_mode("entry")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when {
    !context.task_grant_covered &&
    (resource.effect != "read_only" || !context.task_grant_clauses.isEmpty())
}
unless { context.approved_rules.contains("platform::outside-task-needs-approval") };
