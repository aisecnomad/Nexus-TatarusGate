# Release and phase evidence

From the repository root, install the pinned traceability dependencies in a disposable environment. Then run

```sh
python3 tools/traceability/acceptance.py
python3 tools/traceability/acceptance.py --json
python3 -m unittest discover -s tools/traceability
```

The first command gives totals for the checked-out revision. The second lists the proposed responsible team, route, test, failure condition and recorded result for each gate. Traceability CI checks that the [matrix](acceptance.json) covers every [Release 1a claim](../release-contract.md) and every [roadmap exit](requirements/23-roadmap.yaml) exactly once. Team names identify responsibilities for planning. They assign no signing or release authority.

## Interpreting results

A [maintainer decision on 2026-12-10](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7592365448) defers operational qualification while implementation continues. Both outputs show the required evidence under `deferred_qualification`. Phase 4 still needs measured regional failover under RMP-112. Phase 5 still needs a four-week soak, game days and the outside red-team report under RMP-120. The roadmap lists RMP-120 as a deliverable, so it remains visible separately from the 33 exit gates. Deferral grants no pass or release approval.

A null candidate means no deployment was submitted. Library and integration tests can support a claim without showing it on a deployment. The requirement counts come from [named tests](evidence.yaml). A link to a test cannot close a gate. A phase can also require multiple independent exercises, a particular observation window or an external review. The matrix does not replace the missing specification control matrix or authorise release.

The matrix records one candidate and one explicit top-level `profile`. Choose
`production` or [`test-environment`](../adr/0035-pre-release-1a-test-environment-qualification.md).
Clear results when changing either the candidate or the profile. Retain prior attempts
in the evidence store.

| Profile | Contract state for a deployed or independent pass | Dashboard count |
| --- | --- | --- |
| `production` | Shown on the path | `claims.deployed` |
| `test-environment` | Shown in a test environment | `claims.test_environment` |

Only production passes count toward roadmap exits. The dashboard checks that every
qualified state in the contract agrees with the profile and its recorded results.

To record a run, set `candidate` to an object with the full Git `commit`, `deployment_sha256` of the immutable [deployment manifest](../how-to/qualify-release-1a.md#the-deployment-manifest) and `environment`. Key each entry in `results` by claim or exit ID. Include the same `candidate` object, `level` (library, integrated, deployed or independent), `conditions`, `outcome` (pass, fail or inconclusive), and an HTTPS `evidence` link. An independent result means an independent review of the named deployment. Never include credentials, personal data or signed access links.

An optional top-level `tree` in `acceptance.json` pins the candidate commit’s Git tree. Use the full lowercase object ID from `git rev-parse --verify "${commit}^{tree}"`. Candidate review checks that pin against the selected commit in the local clone and includes it in the signed review. Keep the three fields in each `candidate` object unchanged.

Use a stable HTTPS permalink without user information or query parameters. A simple section anchor such as `#results` is allowed. Keep private reports behind authentication in the evidence store and review the path itself for sensitive data. The dashboard never fetches the link.

A release reviewer must verify the linked evidence, signatures, conditions and exact binary digests. The check validates structure and consistency only. Record any deployed pass in the contract in the same change. A failed or inconclusive rerun removes the deployed designation. No check infers operational status from merged code.

## Candidate review

For Release 1a, [check the observations](../how-to/qualify-release-1a.md)
before submitting the candidate and results for review. The
[binary comparison and review procedure](../how-to/review-release-candidate.md)
repeats the checks against the registered rows.
It requires the complete set of ten passes for the selected
commit, manifest, environment and profile. Each maintainer must select the
same profile explicitly for review and verification. The dashboard remains available for
partial records during engineering. Phase 4 and 5 operational exercises
remain separate from this check.

## Performance evidence

For RC-10 record the rig, software versions, signed bundle digests and rule counts, request mix, concurrency, warm-up, sample count and time window before testing. Replay the same workload with and without the gateway. Report both p99 figures, added latency, error rate and denied calls under normal load and with each dependency failing separately. Keep failures in the population. Retain raw timings and the sampling method. Compare the policy component separately against RMP-062 on its reference rig. A local component benchmark cannot establish route latency.
