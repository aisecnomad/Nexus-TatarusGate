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

To record a run, set `candidate` to an object with the full Git `commit`, `deployment_sha256` of the immutable deployment manifest and `environment`. Key each entry in `results` by claim or exit ID. Include the same `candidate` object, `level` (library, integrated, deployed or independent), `conditions`, `outcome` (pass, fail or inconclusive), and an HTTPS `evidence` link. An independent result means an independent review of the named deployment. Never include credentials, personal data or signed access links. Retain earlier attempts in the evidence store. Clear results when changing the candidate.

Use a stable HTTPS permalink without user information or query parameters. A simple section anchor such as `#results` is allowed. Keep private reports behind authentication in the evidence store and review the path itself for sensitive data. The dashboard never fetches the link.

A release reviewer must verify the linked evidence, signatures, conditions and exact binary digests. The check validates structure and consistency only. Record any deployed pass in the contract in the same change. A failed or inconclusive rerun removes the deployed designation. No check infers operational status from merged code.

## Candidate review

For Release 1a, [check the observations](../how-to/qualify-release-1a.md)
before submitting the candidate and results for review. The
[binary comparison and review procedure](../how-to/review-release-candidate.md)
repeats the checks against the registered rows.
It requires the complete set of ten deployed passes for the selected
commit, manifest and environment. The dashboard remains available for
partial records during engineering. Phase 4 and 5 operational exercises
remain separate from this check.

## Performance evidence

For RC-10 record the rig, software versions, signed bundle digests and rule counts, request mix, concurrency, warm-up, sample count and time window before testing. Replay the same workload with and without the gateway. Report both p99 figures, added latency, error rate and denied calls under normal load and with each dependency failing separately. Keep failures in the population. Retain raw timings and the sampling method. Compare the policy component separately against RMP-062 on its reference rig. A local component benchmark cannot establish route latency.

## Isolated environment

Release 1a does not require a multi-node Kubernetes cluster. The qualified environment is one Linux host and three network namespaces, recorded as `isolated-netns-envoy-1.40.2`. The workload namespace may open TCP only to stock Envoy `1.40.2`. The connector listens on the proxy namespace loopback. A second segment is present and rejected from the workload. The handler is the connector's record backend. From the proxy namespace, the agent identity presents the captured credential over TLS with a tools/call and is refused with HTTP 401. The record handler sees no read.

This environment does not establish a rolling 30-day multi-gateway percentile, a process crash with a persistent volume, or the design target that the gateway be at most 15% slower than the handler. Those limits are part of the recorded conditions. The harness is `tools/qualification/isolated-envoy/run.sh`. Its measured report is [envoy-isolated/report.json](envoy-isolated/report.json).
