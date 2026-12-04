# 0002. The first release is the deterministic security kernel

Status: Accepted

## Context

The architecture specification describes a five-phase programme: four kinds
of enforcement point, two data planes, content inspection with classifiers
and an auditor model, a token vault, memory mediation, sandboxing, a
multi-cluster tier and a compliance evidence pipeline. Its roadmap puts the
controls that do not depend on a model first, and says of them that "policy,
approval and the sandbox are the whole defence against a hijacked agent" in
release 1a.

An implementation that covers every chapter thinly would be worse than one
that implements the load-bearing controls completely: a security product is
judged by the control that is missing or fake.

## Decision

This repository implements the deterministic kernel, for a single cluster or
a standalone host, for MCP tool calls over Streamable HTTP:

- workload identity on mutual TLS with SPIFFE IDs, and the lifecycle's eight
  gates with their ordering rules;
- delegation tokens: minting, exchange, narrowing, hop budgets, sender
  binding and request-bound proofs;
- the Registry: signed entries, typed grants, tool-definition pins and
  drift handling;
- policy: a platform floor and team rules in Cedar, with typed arguments and
  exact decimals;
- human approval bound to the exact request with WebAuthn;
- revocation with a signed list, a freshness heartbeat and the staleness
  ladder;
- receipts in a hash chain with signed checkpoints, the write-ahead log, and
  the rule "no record, no action";
- the Token Service, the Revocation service, a WAL replica, the Approval
  Verifier, a reference gateway and the `tatarusctl` command-line tool.

The following are **not built**, and the product says so wherever it matters
(a receipt records `inspection: not_built`; documentation lists each item):

- content inspection: classifiers, spotlighting, the auditor model, the deep
  path, DLP and redaction;
- A2A mediation and LLM routes, including model budgets;
- the sidecar, middleware and hook enforcement modes, and the Envoy data
  plane;
- the Token Vault, memory mediation and the sandbox runtime;
- the Approval Broker's delivery integrations (only the `Notifier` interface
  exists), the Audit Ledger service (verification is offline, in
  `tatarusctl`), the Kubernetes controller and admission webhooks;
- hardware key-manager adapters, and therefore any production key custody
  (see record 0004);
- solver-backed policy proofs;
- the multi-cluster tier and the compliance evidence exports.

The requirements register under `docs/traceability/` records the status of
every requirement extracted from the specification: built and tested, built
in part, or not built.

## Consequences

- What is built can be defended line by line, and each control has tests for
  its refusal as well as its acceptance.
- A deployment gets no protection against prompt injection beyond what
  policy, approval, taint floors and revocation give. That is the
  specification's own position for release 1a, and it must be stated to
  adopters.
- The crates are shaped so that the missing parts attach without changing
  the kernel: inspection is a stage in the Engine with a typed result, and
  other enforcement modes call the same Engine library.
