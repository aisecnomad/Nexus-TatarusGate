<!--
Review policy: docs/governance/review-policy.md. One concern per pull request.
Write "none" where a section does not apply, and say why. Delete nothing.
-->

## Concern

<!-- The one thing this pull request changes, and why, in a sentence or two. If it needs "and", split it. -->

## Ledger item

<!-- The ledger item, finding or issue this answers (for example CR-21, CCA-046, #123). One item. -->

## Security impact

<!--
Which production invariants (docs/spec/invariants.md, INV-xx) and control-matrix rows
(docs/spec/control-matrix.md) this touches, and how: strengthened, weakened, unchanged.
Say whether it is security-relevant as review-policy.md defines it. A weakening needs a reason.
-->

## Tests run

<!--
The commands you ran and their result, and the named tests you added or changed
(crate::target::function). A test you did not run is not listed here.
If a test named in control-matrix.md, invariants.md or evidence.yaml was renamed or removed,
say which documents you updated.
-->

## Known limits touched

<!-- IDs in docs/kernel/known-limits.md that this adds, changes or closes, or "none". -->

## Checklist

- [ ] This pull request carries one concern, and no unrelated change rides along.
- [ ] The author is not the approver: the approving review will come from a human who neither authored this change nor directed the AI session that wrote it. If no such reviewer exists yet, this box stays unticked and the reason is stated above.
- [ ] Any ballot or vote cited here is recorded as opinion; no security-relevant decision rests on it alone.
- [ ] Every claim of a test names one that exists and that I ran on this head.
