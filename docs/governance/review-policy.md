# Review policy

This page states who may approve a change to `main`, how commits and releases are signed and by whom, what one pull request may carry, and what an AI session's vote counts for. It also lists the exact ruleset settings that make the platform enforce the parts it can. Changing a ruleset is an owner action in the GitHub settings; nothing in this repository changes one. What the rulesets enforce today is in [branch-protection.md](branch-protection.md); this page is what they should enforce, and when.

**Status, 9 December 2026.** None of the five rules below is enforced by the platform yet, and rule 1 cannot be met by any merge until a second human maintainer exists. Saying so is part of the policy: until a rule is met, a pull request says it was not met, and nothing in this repository is described as reviewed.

## Terms

- **Development identity.** The maintainer's GitHub account, and every AI session, which acts under that same account. GitHub cannot tell a session's push, comment or tag from the maintainer's.
- **Author of a change.** The account that opened the pull request or pushed its commits, and any human who directed the AI session that wrote it.
- **Security-relevant.** Anything that changes a control in the [control matrix](../spec/control-matrix.md), a [production invariant](../spec/invariants.md), the threat model, the [known limits](../kernel/known-limits.md), a CI gate, a ruleset or repository setting, dependency or supply-chain policy, key handling, the release path, or this policy.

## The rules

### 1. One approving review by a human who did not author the change

Every pull request into `main` needs at least one approving review from a human who is not its author. An author's own approval never counts, and GitHub does not count one. A review by an AI session is input to the reviewer and is never the approval, whatever it says.

A change an AI session wrote under the maintainer's account has the maintainer as its author: the maintainer directed it and the account opened it. The approving reviewer must therefore be a second human, under their own account. Until one exists, no merge meets this rule; the pull request template's author-is-not-approver box stays unticked, with the reason.

The approval goes stale when the branch changes: the approval must be for the last push, by someone other than whoever made it.

### 2. Signed commits

Every commit that reaches `main` carries a signature GitHub verifies. A maintainer signs with a key published on their GitHub account. GitHub signs the merge and squash commits it creates itself.

An AI session never holds a maintainer's signing key. Its commits on a pull request branch are unsigned, so they reach `main` only inside a commit GitHub creates and signs: a squash. A merge commit carries the branch's unsigned commits onto `main`, and GitHub refuses it once signatures are required, because the rule applies to every commit a merge adds. Whether a rebase merge passes depends on whether GitHub signs the commits it rewrites; confirm that on the settings page before relying on it. The merge method itself stays the owner's choice ([branch-protection.md](branch-protection.md)); this rule only says which methods can satisfy it while sessions do not sign.

A signature proves which key or which GitHub merge made a commit. It does not prove which human approved it. Rule 1 does that.

### 3. A publishing identity separate from the development identity

A release (a `v*` tag, its attestation, any published artifact) is cut only by a publishing identity: a GitHub App installation or a deploy key used for nothing else, whose private key is never present in a development environment or an AI session, and which cannot push to branches. The development identity cannot create a `v*` tag.

[SECURITY.md](../../SECURITY.md) already makes a separate publishing identity part of the release trust root, and asks that two maintainers approve a release; both wait on this rule and on rule 1.

### 4. No omnibus merges

One pull request carries one concern: one ledger item, one finding, or one fix, with its tests and the documents it changes. A change that needs "and" to describe is split before review. A branch that holds several concerns, as a session branch often does, is landed as several pull requests.

Pull requests #225 (fourteen findings in one change) and #227 (one audit issue across Rust, Go, TypeScript, Python, CI and documents) are the shape this rule stops: a reviewer cannot hold that much in one review, and a revert cannot take one concern back. No ruleset can enforce scope. The reviewer refuses an omnibus pull request, and the template asks for its one concern. A squash of a multi-concern branch makes an omnibus commit, so a squash does not satisfy this rule by itself.

### 5. AI-session ballots record opinion and decide nothing security-relevant

Votes, ballots and tallies among AI sessions, including the coordination-ledger ballots, are recorded as the opinion of the sessions that cast them. They do not accept an ADR, change or waive a control or a gate, close a finding, mark a control supported, or choose among the options of an [open question](../spec/open-questions.md), when the matter is security-relevant. Such a decision is made by a named human maintainer, recorded in the pull request or ADR that carries it, and approved under rule 1.

Decisions already recorded from ballots stand as recorded opinion until a maintainer ratifies them. The security-relevant ones are:

- ADR 0001, accepted as the record of the 4 December 2026 session ballot (language per plane);
- vote `V7` and ADR 0018 (the decision path is a library; [open question](../spec/open-questions.md) C-17), which decides process isolation of the Engine;
- vote `V9` (the canonical number range rule in [INV-03](../spec/invariants.md)).

A session may still propose, analyse, review and vote. The vote is evidence of what the sessions thought, not a decision.

## Ruleset settings to change

Values are named as the rulesets REST API names them (`PUT /repos/{owner}/{repo}/rulesets/{id}`). The "Now" column is what [branch-protection.md](branch-protection.md) recorded on 7 December 2026.

### Ruleset `main` (28669761)

| Setting | Now | Set to | Precondition |
| --- | --- | --- | --- |
| `pull_request.parameters.required_approving_review_count` | `0` | `1` | A second human maintainer has write access. Before that, `1` blocks every merge. |
| `pull_request.parameters.require_last_push_approval` | `false` | `true` | Same time as the count. The last push must be approved by someone other than its pusher. |
| `pull_request.parameters.dismiss_stale_reviews_on_push` | `true` | `true` (keep) | None. |
| `pull_request.parameters.required_review_thread_resolution` | `true` | `true` (keep) | None. |
| `pull_request.parameters.require_code_owner_review` | `false` | `true` | [`CODEOWNERS`](../../CODEOWNERS) names the second human on every line. With one owner it blocks every merge the owner's account authored. |
| rule `required_signatures` | absent | add `{"type": "required_signatures"}` | The maintainers have published their signing keys, and the owner accepts that unsigned session commits then land only by squash (rule 2). |
| `bypass_actors` | `[]` | `[]` (keep) | None. `tools/ci/tests/test_governance.py` asserts it for the recommended file. |
| `required_status_checks` | `Verified CI`, `integration_id` 15368, strict | keep | None. |
| CodeQL, code quality, Copilot review, deletion, non-fast-forward | as recorded | keep | None. |

### Ruleset `release tags` (28939859)

| Setting | Now | Set to | Precondition |
| --- | --- | --- | --- |
| rules `deletion`, `non_fast_forward`, `update` | present | keep | None. A release tag stays immutable for everyone, the publisher included. |
| rule `required_signatures` | absent | add `{"type": "required_signatures"}`, if the settings page offers it for tag rulesets | As for `main`. The commit under a `v*` tag must carry a verified signature; the release gate already refuses a tag whose commit `main` does not contain. |
| `bypass_actors` | `[]` | `[]` (keep) | None. A bypass actor here would be exempt from the immutability rules too, so the publisher's right to create tags does not go here. |

### New ruleset `release tag creation`

Rule 3 needs tag creation restricted to the publishing identity. A bypass actor is exempt from every rule in its ruleset, so this lives in its own ruleset and 28939859 keeps no bypass:

```json
{
  "name": "release tag creation",
  "target": "tag",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["refs/tags/v*"], "exclude": [] } },
  "rules": [ { "type": "creation" } ],
  "bypass_actors": [
    { "actor_id": "<publishing GitHub App id>", "actor_type": "Integration", "bypass_mode": "always" }
  ]
}
```

For a deploy key instead of an App, the bypass entry is `{"actor_id": null, "actor_type": "DeployKey", "bypass_mode": "always"}`, and that key must be the repository's only deploy key with write access. The ruleset can be applied now with `bypass_actors: []`: no one can then create a `v*` tag until the publishing identity exists. No tag exists yet, so nothing is lost. If a recommended file is added for it beside [recommended-tag-ruleset.json](recommended-tag-ruleset.json), it needs its own test in `tools/ci/tests/test_governance.py`, because the existing tag test asserts that no bypass actor exists.

### Order

1. Now: apply `release tag creation` with no bypass actor. The development identity, sessions included, can no longer cut a release.
2. When the publishing identity exists: add it as that ruleset's only bypass actor.
3. When the maintainers' signing keys are published: add `required_signatures` to 28669761 and, if offered, to 28939859.
4. When a second human maintainer has write access: set the review count to `1` and `require_last_push_approval` to `true`; add them to every line of the root `CODEOWNERS`; then set `require_code_owner_review` to `true`.

Each step is recorded in [branch-protection.md](branch-protection.md), read back from the API, as the steps so far were.

## What the platform cannot enforce

- That a reviewer is a different human, when two people share an account. Rule 1 rests on one person, one account.
- That a pull request carries one concern (rule 4).
- That a session's vote was treated as opinion (rule 5).
- That a signing key or a publishing key stays out of session environments (rules 2 and 3).

These four rest on the reviewer and the maintainer. The [pull request template](../../.github/PULL_REQUEST_TEMPLATE.md) asks the author to state them, which makes a breach visible after the fact, not impossible.
