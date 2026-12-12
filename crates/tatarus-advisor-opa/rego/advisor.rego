# An example advisor policy for the contract of `tatarus-advisor-opa`.
#
# `input` is the Engine's decision input, in the layout
# `tatarus-policy/decision-input/1`. The Engine asks for the one rule
# `data.tatarus.advisor.decision`, and reads `allow`, `deny` or
# `require_approval` from it.
#
# Write the decision as one rule with an `else` chain, as below, so that
# exactly one value is defined for every input. If two bodies of a complete
# rule match, OPA answers with an error, and an error denies the call.
#
# A condition over a member the input does not have is false, and is not an
# error: `input.context.input.note in blocked_notes` does not match a call
# with no note, and the chain goes on to the next branch. Write a deny so
# that a missing member denies where that matters. A built-in function that
# fails (a date that does not parse) is an error, and denies the call: the
# Engine asks with `strict-builtin-errors`.
#
# The first branch refuses an input in a layout this policy was not written
# for. A new layout has a new `format`, and a policy that read it with the
# old member names would find nothing to object to.
#
# An advisor can only restrict. `allow` here means "no objection": it does not
# permit a call that the Cedar policy denies, and the Engine does not ask
# about such a call at all.
package tatarus.advisor

blocked_notes := {"chargeback-dispute"}

# Refunds of 500.00 or more need two people from the finance group.
large_refund_cents := 50000

decision := {"decision": "deny", "rule": "opa::unknown-format"} if {
	not input.format == "tatarus-policy/decision-input/1"
} else := {"decision": "deny", "rule": "opa::blocked-note"} if {
	input.resource.name == "issue_refund"
	input.context.input.note in blocked_notes
} else := {
	"decision": "require_approval",
	"rule": "opa::large-refund",
	"approvers": "group",
	"group": "finance-approvers",
	"rota": "finance-oncall",
	"approver_count": 2,
} if {
	input.resource.name == "issue_refund"
	input.context.input.amount_cents >= large_refund_cents
} else := {"decision": "allow"}
