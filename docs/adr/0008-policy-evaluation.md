# 0008. Cedar decides, errors deny, and a permit cannot be forged in code

Status: Accepted

## Context

The specification's second principle is "rules decide, and models only
advise": only a Cedar permit can allow an action, a platform floor cannot be
overridden by a team, an evaluation error is a denial, and approval is a
policy outcome and not a side channel.

## Decision

1. **Cedar is the only authority.** The Engine evaluates signed bundles with
   the `cedar-policy` crate. Nothing else can produce an allow.
2. **A permit is a type.** `Permit` has a private constructor in
   `tatarus-policy`. The only way to obtain one is a completed evaluation
   whose result was allow. Later stages take a `Permit` argument, so a code
   path that skipped policy does not compile.
3. **Errors deny.** A policy that fails to evaluate, a missing attribute, an
   entity that cannot be built and a bundle that fails validation all end in
   a denial with the reason `policy_error`, distinct from `policy_denied` so
   that operators can tell a broken rule from a working one.
4. **The floor forbids only.** The platform floor is a bundle of `forbid`
   policies. Because a Cedar `forbid` overrides every `permit`, a team rule
   cannot weaken it. A floor bundle that contains a `permit` is refused when
   it is loaded.
5. **Approval is a forbid that an approval lifts.** A rule that requires
   approval is written as a `forbid` annotated `@effect("require_approval")`
   whose condition ends `unless { context.approved_rules.contains("<id>") }`.
   Evaluation without approvals reports the rule as a hold. After the Token
   Service has verified the approvers' signatures, the Engine evaluates
   again with exactly the rule identifiers that were satisfied. A rule that
   was not approved still forbids.
6. **Teams are confined structurally.** A team's policies are scoped by
   construction to resources in the team's namespace. The check is on the
   parsed policy, not on a naming convention.
7. **Typed arguments.** Tool arguments reach policy only after schema
   validation, as a typed record in which money is an exact decimal. A value
   that cannot be represented exactly refuses the call.
8. **Denials do not explain themselves to the caller.** The caller receives a
   reason code and a trace ID. Rule names and policy text are written to the
   receipt.

## Not built

The specification's publish-time proofs (a solver showing that a new bundle
does not permit what the floor forbids, and change-impact analysis) are not
built. No solver was available in the build environment, and a proof that
was never run is worse than none. The floor's precedence is guaranteed by
Cedar's semantics (decision 4), which is the property the proofs would have
re-checked. The OPA advisor is also not built.

## Known limits

The loader's analysis is sound for the cases it checks and says so when it
cannot check one: at most 10 optional-attribute paths per rule, all
combinations checked. A call chooses which optional arguments it carries, so
a rule that tests one with `has` loads only in a form where leaving the
argument out cannot make a forbid or an approval rule match less, or a permit
match more. Both directions are refused (`FailsOpenOnMissingValue` and
`GrantsOnMissingValue`) and pinned by tests, including a forbid with an
unrelated alternative and a permit limited by an `unless` clause. The cost is
that some correct rules are refused, and that a permit meant to grant a call
because an argument is absent cannot be written. A `Permit` is bound to its
request by `covers`, which the dispatcher must call. See
[known limits](../kernel/known-limits.md).

## Consequences

- An approval cannot be granted by anything except a re-evaluation that the
  approval makes true, so the audit trail and the decision cannot drift
  apart.
- Rule authors must write the `unless` clause exactly. The bundle compiler
  generates it from a JSON rule form, and the loader rejects an
  approval-annotated policy without it.
