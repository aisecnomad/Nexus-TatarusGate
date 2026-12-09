# ADR 0028 — Provenance travels with the value, and the classifier only advises (`CR-20`)

- **Date:** 2026-12-09
- **Status:** Accepted; default behaviour unchanged, per-bundle opt-in
- **Crates:** `tatarus-core` (`provenance`), `tatarus-inspection` (`zones`, `quarantine`), `tatarus-engine` (`provenance`)
- **Requirements:** `INS-002`, `INS-003`, `INS-052`, `INS-053`, `INS-078..095`, `INS-098..116`, `CR-08`, `CR-20`

## Context

Four facts about the pre-`CR-20` kernel motivated this record.

1. Taint was two monotonic booleans on the whole delegation tree
   (`TaintFlags { untrusted_content, sensitive_data }`). Once a tree had read
   one web page, every later call carried `untrusted_content`, the floor and
   team rules that test `context.tree` held or denied them, and the tree ran
   into suspension. There was no way for a tree to recover, even for a call
   made entirely of values the user had typed.
2. The fast path's injection detector was a list of English substrings
   (`detect_prompt_injection`). It is bypassable by synonym, by homoglyph
   outside the fold table and by indirection, and nothing should be *trusted*
   because that list did not fire. Where it was the thing that decided
   trust, it was a content classifier in the control path.
3. Spotlighting rewrote Zone 3 content with HMAC markers (`«TG:Z3:<tag>:START»`)
   that no consumer ever read back. Content was being changed for a reader
   that did not exist, so a stripped or forged marker was never noticed.
4. The Engine already derived per-argument zones from `ArgZoneIndex`
   (`CR-08`), an index keyed by HMAC of the normalised value that records the
   zones in which the tree saw every value. That is a per-value provenance
   index in all but name.

The shape to reach is the one CaMeL describes: capabilities travel with
values; control flow decides on labels; a classifier can add to a label and
never subtract from it; and every release of a value from its label is an
explicit, recorded event.

## Decision

### 1. The label

`tatarus_core::provenance::Provenance` labels one value with:

- **origins** — a set of `Origin`: `User`, `PinnedSystem`, `ToolResult { tool, call }`,
  `Document { id: Sha256Digest }`, `ModelOutput`;
- **zone** — the `DataZone` in which the value may instruct, where Zone 3 *is*
  the trust class "untrusted content"; this is the projection the Engine puts
  into `context.arg_zones`, so a label and the zone Cedar reads cannot disagree;
- **sensitive** — a set of `SensitiveClass` (`PersonalData`, `Secret`, `Mnpi`);
- **allowed sinks** — a `SinkSet` over `SinkClass` (the six action classes plus
  `Agent` and `Model`), every sink at birth and narrowed by a `SinkPolicy`;
- **declassifications** — the `DeclassificationRecord`s in the value's history.

No text from the value is ever in the label: origins are identifiers and
digests, reasons are strings chosen by code. A label is safe on a receipt and
serialises with `serde`.

### 2. The join rule

`Provenance::join` is a least upper bound in the restrictive order:
origins ∪, zone `combine` (max), sensitive ∪, allowed sinks ∩,
declassifications ∪. It is commutative, idempotent and monotone
(`is_bounded_by` is the order; the test
`join_is_monotone_commutative_idempotent_and_never_lowers` checks all three
over a set of labels). The narrowing operations — `demote_to`,
`raise_untrusted`, `mark_sensitive`, `apply_sink_policy` — only move down.
Nothing in the module moves a label up except `Labeled::declassify`.

One place in the kernel is deliberately **not** a join. `ArgZoneIndex`
keeps a label per zone the value was seen in and, as `INS-078` has always
said, resolves to the most trusted zone at which the *exact* canonical value
was independently seen: a value the user typed is the user's even if a web
page also contained it. The label an argument gets is the join of the
sightings *at that zone*, plus the sensitive classes of every sighting
(sensitivity never drops), and `all_seen_zones` still records the Zone 3
sighting for the receipt. Known limit INS-1 pins this choice.

### 3. The quarantined reader, and what the classifier is now for

`Labeled<T>` gives up its value only through `read_quarantined`, which returns
the value and a `ReadObligation { label, advisory, markers }`, or through
`declassify(reason, approver)`, which returns the value, a label that carries
the record, and the record itself. `Debug` prints the label alone.

`tatarus_inspection::quarantine::read_quarantined_text` is the reader for
tool results. It is also the consumer spotlighting lacked:
`unspotlight_block` recomputes the block's tag from the tree's seed, compares
the start and end tags in constant time, strips the markers and the woven
datamarks, decodes an encoded block, and reports `Intact`, `Missing` or
`Tampered`. A block that does not verify is returned with every marker shape
stripped and its label raised to untrusted content.

Tool results are labelled at ingestion by origin and by the zone the Registry
assigns the tool (`Provenance::at_ingestion`), **never** by substring
detection. The fast path still runs, but its role is fixed: through
`apply_advisory` an injected-instruction finding raises the label to
untrusted content and a detected data class marks it sensitive, the verdict
is written on the obligation as `AdvisoryVerdict::{NotConsulted, Clear, Raised}`,
and no verdict can make content trusted. The detector is advice, and the
receipt says so.

### 4. The Engine: two checks, both apply

The Engine derives a label for every declared argument from the index (the
zones in `arg_zones` are `label.zone()`; a caller's narrowing demotes the
label), applies the bundle's `SinkPolicy` and, after Cedar and the advisor
have spoken and before any budget is reserved:

- **Fine check.** If an argument's label does not allow one of the tool's
  sinks (`tool_sinks`: the Registry's action classes, plus `Agent` for an
  agentic backend), the call is denied with the fixed reason
  `SINK_DENIAL_REASON = Reason::PolicyDenied` at `Stage::Authorize`, whatever
  the tree's taint booleans say. The record and the decision carry the
  `SinkDenial { argument, sink, label }`. If the Approval store has verified a
  human approval against this exact request (`approved_rules` non-empty), the
  approval **is** the declassification: the call proceeds and the record
  carries a `DeclassificationRecord` with `Approver::VerifiedApproval { rules }`.
- **Coarse check.** `tree_taint` stays the caller-supplied upper bound Cedar
  reads (its boundary note is unchanged). With `CoarseTaintCheck::Required`
  it reaches Cedar as it is. With `CoarseTaintCheck::PerValueWhenTrusted`,
  and only when the view is `Known`, its `untrusted_content` flag is set, the
  call has at least one projected argument and every argument's label is
  trusted (not Zone 3, no sensitive class), Cedar sees `untrusted_content`
  cleared and the record carries a `DeclassificationRecord` with
  `Approver::Bundle { namespace }`. `sensitive_data` is never relaxed; an
  `Unknown` view is never relaxed; a call with no arguments is never relaxed.

### 5. The declassification record

```text
DeclassificationRecord {
  reason:              fixed string chosen by code (never value text),
  approver:            Person { subject } | VerifiedApproval { rules } | Bundle { namespace },
  from_zone:           the zone before release,
  released_sensitive:  the sensitive classes cleared,
  origins:             the origins of the value at release,
}
```

The record is written into the label of the released value (so a label that
was ever lowered can be told from one that never was, and a join carries it
forward) and returned on its own for the receipt. There is no silent release.

### 6. Configuration, default and migration

`EngineCallRequest::provenance: ProvenanceRules { sinks, coarse_taint }`.

- **Default** — `ProvenanceRules::default()` is `SinkPolicy::cedar_only()`
  (every trust class may reach every sink; Cedar's rules over `arg_zones` and
  `context.tree` are the only check) and `CoarseTaintCheck::Required`. Under
  the default every decision is what it was before this record; the existing
  `tatarus-engine` and `tatarus-inspection` suites are the oracle and pass
  unchanged, and `provenance_labels.rs` pins the default outcomes next to the
  opt-in ones.
- **Opt-in** — a bundle that wants the per-value model sets a `SinkPolicy`
  (`SinkPolicy::strict()` is the fail-closed starting point: untrusted content
  reaches `Model` and `InternalRecord` only; sensitive data reaches anything
  but `ExternalSink` and `Agent`; a sensitive class the policy does not list
  reaches nothing) and, if it wants trees to recover,
  `CoarseTaintCheck::PerValueWhenTrusted`. `ProvenanceRules::strict_per_value()`
  is both. `tatarus-policy` does not yet carry the option in the signed
  bundle, so the adapter that builds the request is where the bundle's
  declared option is read today (known limit ENG-2).
- **Migration path** — (1) adapters label tool results at ingestion with
  `Provenance::at_ingestion` and index identifiers with
  `ArgZoneIndex::index_labeled`, so origins appear on receipts;
  (2) a bundle turns on a `SinkPolicy` and watches `sink_denial` on its
  records; (3) the bundle turns on `PerValueWhenTrusted` once its tools'
  arguments are values the index can match; (4) the signed bundle format gains
  the option and the adapter's field becomes a projection of it.

## Consequences

- **Positive.** A tree can recover: a call made of user-supplied values is
  not held because an earlier call read a web page, when its bundle says so.
  Trust is decided by origin and Registry zone, not by a phrase list. The
  phrase list still catches what it catches, as advice that only raises.
  Spotlighting markers have a reader, and a stripped or forged marker is now
  recorded and raises the label. Every release of a value is a record on the
  receipt.
- **Cost.** A label per argument on every record (`ProvenanceRecord`); one
  extra map clone per resolution in `ArgZoneIndex::resolve`. Adapters that
  construct `EngineCallRequest` add one field.
- **What this does not do.** It does not make the substring detector good;
  it stops it from being the thing that decides. It does not relax
  `sensitive_data`. On an ephemeral workload whose index has seen Zone 3,
  every unmatched value — including every number and boolean — is Zone 3, so
  a call with a numeric argument cannot recover on such a tree (known limit ENG-4).
  It does not put the opt-in into the signed bundle yet.

## Alternatives considered

- *Make the strict sink policy the default.* Rejected for this record: it
  changes outcomes the existing suites pin (an argument narrowed to Zone 3
  reaching a financial tool that Cedar permits), and the task's contract is
  that the default is unchanged until a bundle opts in.
- *Make an argument's label the join over every sighting.* Rejected: it
  reverses `INS-078` and would make a value the user typed untrusted because
  a page quoted it. Recorded as limit INS-1 instead, with `all_seen_zones` on the
  receipt.
- *Remove spotlighting rewriting.* Rejected in favour of giving it a reader:
  the markers are what let the reader prove a block reached the model as the
  gateway framed it.

## Amendment (2026-12-09): the coarse opt-in and C-5, and a label for every argument

Review fixes in `tatarus-engine` and `tatarus-policy`. The body above is kept as
history; where it disagrees, this section decides.

**The opt-in reaches the rules only.** §4's coarse check was done by giving the
decision input a relaxed `context.tree`. The same field is what the
self-approval check of [open question](../spec/open-questions.md) C-5
(`INV-11`), the advisor and the permit read, so on a tainted tree a call made
only of trusted values turned a hold for the user in `sub` into a
self-approval pause, and the user's own approval allowed it. A call made of
values the user typed can still have been asked for by the content that
tainted the tree. Now `context.tree` is always `tree_taint` as given, and the
relaxation is a separate argument:
`tatarus_policy::evaluate_with_rule_taint(store, input, RuleTaint::UntrustedContentCleared)`
clears `untrusted_content` only in the `context.tree` record the Cedar rules
read. The self-approval check, `Permit::taint` and `covers`, the input digest
and the advisor's input keep the tree's taint; `sensitive_data` is never
cleared and an `Unknown` view still reads as fully tainted.

**Who may release on such a tree.** While the tree's taint has
`untrusted_content` set or cannot be read, or `sub` is not a user:

- an advisor `RestrictHold` for `SelfUser` is a `policy_error` at Authorize in
  the Engine, as it already was in `tatarus-pap`;
- the fine check's release (§4) counts only an approval the Engine can show a
  group gave: the store's hold for that rule names a group
  (`PolicyStore::hold_approvers`), or it is the rule of the advisor's group
  hold on this call. A self-approval, or one for a rule neither names,
  releases nothing (ENG-3).

**Labels.**

- Every top-level argument has a label, a declared member policy cannot read
  included. That label is not in `arg_zones` but feeds the fine check and the
  `PerValueWhenTrusted` test, so page text in a member Cedar does not see can
  no longer count as "every argument trusted" (ENG-6).
- The name of an object member the schema does not declare at its place is
  labelled like a string value; inside a value policy cannot read, every name
  is (ENG-6).
- A value the index has not seen is Zone 3 whenever `tree_taint` has
  `untrusted_content` set or is `Unknown`, not only once the index has seen
  Zone 3: a fresh index, or a taint that came from another node, cannot tell
  page text from what the user typed (ENG-4).
- The fine check's sinks are `tool_sinks` plus `target_sinks` of the verified
  target the call is forwarded to (its merged action classes, plus `Agent` or
  `Model` for its kind).
- Every refusing argument is recorded (`ProvenanceRecord::sink_refusals`,
  `SinkDenial::refused_sinks`); `sink_denial` stays the first in name order,
  and a release's reason names every argument and sink it released (ENG-5).

Pinned by `tatarus-policy::permit_binding::a_self_approval_hold_stays_a_deny_when_the_rules_read_untrusted_content_cleared`,
`tatarus-engine::provenance_labels::a_self_hold_on_a_tainted_tree_is_refused_even_when_the_bundle_relaxes_the_coarse_flag`,
`tatarus-engine::advisor_hold::advisor_self_hold_on_a_tree_with_untrusted_content_is_a_policy_error` and
`tatarus-engine::advisor_hold::on_a_tainted_tree_only_a_group_approval_releases_an_untrusted_argument_to_a_sink`,
with the label cases in `provenance_labels.rs` and `arg_zone_derivation.rs`.
