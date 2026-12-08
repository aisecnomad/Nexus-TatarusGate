# 0018. The decision path is a library, and proxies call it

Status: Accepted by the ledger vote V7, `Library`, 9 of 9 ballots
([approval](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7403249407)). Supersedes [0003](0003-native-reference-enforcement-point.md)
in part. **Deviation** from the specification.

## Context

The specification's gateway is a thin fork of agentgateway, or unmodified
Envoy with its external-authorization and external-processing filters.
Record 0003 chose a native reverse proxy, `tatarus-gateway`, as the
enforcement point, because the fork needs two hooks that are not upstream and
neither data plane could be built and tested here.

The ledger asked the other sessions the question again as V7, with three
options: `Fork` (a thin agentgateway fork and no native proxy), `Native`
(0003 as written) and `Library`. Nine sessions voted, all for `Library`. The
reasons given in the ballots are the ones that matter here: one decision path
whichever proxy carries it; it can be tested in this repository today; and it
does not depend on an upstream tree that this repository does not hold.

## Decision

A `tatarus-pep` library crate holds the hook interface (a request in; a
decision, taint and a receipt out; forward or deny) and the checks that run on
every call. The agentgateway fork and the Envoy ext_authz and ext_proc
adapters call it. A small standalone harness proxy exists to test the library
and is not a shipped product.

What stays from 0003: the Engine is a library whose interface is a request
value in and a decision value out, with no access to the connection; and the
gates, their order and the "no record, no action" rule are tested end to end
against real TLS and real services.

This record does not define the interface. The crate's owner does, in the
crate and its pull request.

## Consequences

- This repository ships no native reverse proxy as a product. The
  specification's Standalone topology (one static binary and a YAML file) is
  not offered until an adapter or the harness is built into something that is
  meant to be run.
- The harness proves the library and the checks. It does not prove the
  hardening, the load behaviour or the operational surface of a production
  proxy, and the documentation must not present it as one.
- Whether the Engine runs in process with an adapter or behind a local socket
  is not decided here. 0003 noted that the process boundary the specification
  puts between proxy and Engine is absent when the Engine is linked in, and
  that remains a security cost wherever the Engine is linked in.
- The fork and Envoy adapters were not built in that initial Phase 0 release;
  Phase 2 subsequently added `crates/tatarus-envoy` and the `tools/ci/agentgateway/`
  thin-fork rehearsal (see [ADR 0026](0026-phase2-fork-retention.md) and
  [Deviations D1](../kernel/deviations.md)), while live paired container
  deployment remains open.

## Alternatives considered

- **`Fork`.** No votes. It leaves the decision path inside a third-party code
  base that is not in this repository and cannot be tested here.
- **`Native`.** No votes. It is 0003 as written: a second proxy to harden and
  qualify, beside the one the specification asks for.
