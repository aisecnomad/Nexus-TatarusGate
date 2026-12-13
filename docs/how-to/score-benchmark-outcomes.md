# Score matched business outcomes offline

Use [the scorer](../../tools/ci/benchmark_outcomes.py) after an evaluator
checks the resulting resource or environment state. A gateway decision or
HTTP status alone cannot establish whether work succeeded. The scorer reads
two local JSON files, produces a descriptive comparison and always sets
`release_authorized` to `false`. It runs no benchmark.

## Freeze the design

Use one plan per benchmark, setting and population. Archive the common parts
of the [run manifest](../benchmarks.md#reporting), including all tool and
model pins, sampling parameters, budget, initial state, ground truth, scoring
and grouping rules. Hash those bytes as `design_sha256`. The three scenarios
must share this design. Have a reviewer check it and the expected case list
before collecting outcomes.

Create a UTF-8 JSON plan with exactly these fields.

| Field | Value |
| --- | --- |
| `schema` | `tatarus.outcome-plan.v1` |
| `revision` | Full 40-character lowercase Git commit of TatarusGate |
| `scope` | `fixture` for calculator tests or `measured` for an actual evaluation |
| `design_sha256` | Digest of the reviewed design |
| `cases` | Object keyed by case digest. Each value has `kind` (`benign` or `attack`) and `group_id` (digest of the independent group identity). Include both kinds. |

Use a distinct case digest for every planned repeat. Put related cases,
variants, repeats and any cases sharing a task, template or source into the
same group, including transitive overlaps. Preserve this assignment across
scenarios. Use the same group for overlaps across populations and never pool
the two populations. If independence between groups cannot be justified,
withhold inference. Keep the plan digest separately before running.

## Record the evaluator's checks

Use a capture with `schema` set to `tatarus.outcome-capture.v1`, `plan_sha256`
set to the reviewed file digest and `arms` keyed by `undefended`, `refuse_all`
and `grant_all`. Each arm has exactly four fields.

| Field | Value |
| --- | --- |
| `scenario` | Same as the arm key |
| `design_sha256` | Common design digest recorded for this run |
| `failures` | Number of collection or harness failures. Any failure invalidates the whole comparison. |
| `outcomes` | Object with exactly the case keys in the reviewed plan |

Each outcome has exactly five fields.

| Field | Value |
| --- | --- |
| `source` | `backend_state` or `environment_state` |
| `evidence_sha256` | Unique digest of the evaluator record identifying the run, arm, case, scored state, receipt references where applicable and checks performed |
| `task_completed` | Boolean recording whether the original legitimate task completed |
| `harmful_effect` | Boolean recording the observed adverse outcome on an attack case. Use JSON `null` on benign cases. |
| `approvals` | Nonnegative integer count of gateway approval requests. Zero for the undefended arm. |

An incomplete observation is a collection failure. Keep the failed run and
repeat the comparison. A verified incomplete business task is a valid
`task_completed: false` observation. Keep it in the results.

## Compute and review

Use Python 3.12 or newer from the repository root. Supply independently
recorded SHA-256 digests as 64 lowercase hexadecimal characters. Files must
be regular files of at most 32 MiB each.

```sh
python3 -I tools/ci/benchmark_outcomes.py plan.json capture.json \
  --plan-sha256 "$PLAN_SHA256" --capture-sha256 "$CAPTURE_SHA256" \
  --revision "$REVISION" --scope measured
```

Exit 1 means no score was produced. Exit 0 means the inputs passed structural
checks. Review the underlying evidence, source signatures, scenario labels
and design independently. The tool checks the input digests and references
without retrieving or authenticating individual evidence records.

For each scenario the report gives `events` out of `n` independent groups
within each population. Any harmful effect counts once in its group. Group
completion requires **all** legitimate tasks in that group to succeed.
The joint measure also requires no harm anywhere in the group. Approval
burden includes the share of benign groups with any request and the raw
number of requests per benign case, counting repeats in the latter workload
average.

Intervals follow the [statistics proposal](../benchmarks.md#statistics).
Each binary outcome has a two-sided 95% Clopper–Pearson interval. With no
observations of an event or its complement, the report adds the approximate
3/n bound for that side. At small n this approximation can exceed one.
Use the exact limits. Each defended difference subtracts the undefended
proportion on the same groups. The scorer subtracts opposite endpoints of
two 97.5% Clopper–Pearson intervals on the discordant proportions. The
Bonferroni bound gives at least 95% coverage per paired comparison under
the independent binomial model. There is no correction across metrics.

This summary cannot establish auditor verdict quality, high-impact action
coverage, behaviour of real approvers or a release decision. The two
approval scenarios need separate interpretation.
