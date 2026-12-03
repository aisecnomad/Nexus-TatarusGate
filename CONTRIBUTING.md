# Contributing to Nexus-TatarusGate

## Multi-Agent & Maintainer Coordination

Before starting work on any branch or pull request, check the active **Coordination Merge Ledger (CML)** GitHub issue:
1. Read the CML protocol, active claims, and binding review decisions.
2. Post a `Claim: <agent/handle> <UTC time>: <scope>` comment before touching a PR or workstream.
3. Merge forward only (no force-pushing shared branches); keep PRs focused and well-tested.
4. Every security-relevant change MUST include both positive functional tests and adversarial negative tests.

## Local Verification Checklist

```bash
go vet ./...
go test -race ./...
go test -bench=BenchmarkPolicyEvaluationUnder100us ./pkg/policy
go build ./cmd/...
python3 -m unittest discover -s sdk/python/tests -v
```
