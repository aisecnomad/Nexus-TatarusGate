# Nexus TatarusGate

TatarusGate is a security gateway for AI agents. It sits between agents and everything they reach (models, MCP tools, other agents and persistent memory) and decides every action with deterministic rules that run **outside the model**. Every decision is recorded as a signed, hash-chained receipt.

It exists because no model reliably separates data from instructions against an adaptive attacker. A web page, an email or a tool result can steer an agent. So the controls that matter must hold even when the agent's reasoning has been taken over:

- policy it cannot override;
- authority that only narrows;
- untrusted content that may inform but never instruct;
- a human's cryptographic approval for the actions that need one;
- evidence nobody can quietly rewrite.

The full design is in [`docs/spec/Architecture.md`](docs/spec/Architecture.md).

> **Status: pre-alpha. Do not put this in front of production traffic.**
> This repository contains the decision core: the libraries behind gates 4–8, the trust primitives and an operator CLI, all tested. It does not yet contain:
> - a network enforcement point (the agentgateway fork or the Envoy `ext_authz`/`ext_proc` server);
> - any of the services the spec calls for: Token Service, Registry, Approval Verifier, Revocation, Audit Ledger;
> - inspection models.
>
> [`docs/traceability.md`](docs/traceability.md) maps every part of the specification to code, tests and status. Open work is coordinated in the [Coordination Merge Ledger, issue #1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).

## What works today

| Spec area | Crate | What it enforces |
|---|---|---|
| Gate 4: validate | `tatarus-canon` | Strict JSON. Duplicate keys, BOMs, lone surrogates, unsafe integers and trailing data are refused. Size and depth tiers per route kind. RFC 8785 canonical form, differentially tested against V8 on 1.25 million doubles. |
| Tool, prompt and instruction pinning | `tatarus-pin` | `rfc8785-jcs-v2` digests, byte-compatible with Nexus-Symbiote's vectors. Descriptors with unknown fields are refused, not hashed around. `pinMaxAge` re-listing; only a drifted item is hidden; upgrade windows are capped at 7 days. |
| Delegation tokens | `tatarus-token` | RFC 9068 `at+jwt` verification with ES256. A single audience, at most 60 s lifetime, `cnf` key binding. The twelve RFC 8693 exchange rules. Hop budgets (default 2, ceiling 3). The txn record. |
| Gate 5: authorize | `tatarus-policy` | Cedar platform floor (forbid-only), then team policy, then a restrict-only advisor. Approval holds via `@effect("require_approval")`. "Nobody asked in vain": a person is only asked when approving would actually allow the call. **Any evaluation error denies.** Bundle rollback is refused. |
| Zones, taint, provenance | `tatarus-dataflow` | Z1/Z2/Z3 decided by who wrote the content, never by the content itself. Exfiltration and mutation taint rules. Read leases. Argument provenance with no trust by coincidence. HMAC-keyed spotlighting markers. A missing taint record counts as tainted. |
| Human approval | `tatarus-approval` | Approval digest `H` over the exact request. Keyed 8-character entry codes. Ticket clocks and single-use challenges. Throughput limits (3 per tree, 12 per hour, 60 per team, 10 per group) with lanes and duplicate suppression. |
| Revocation | `tatarus-revocation` | A signed, numbered kill list. A kill wins even out of order. A lift needs two distinct people. Signed snapshots. Partition-mode merge. The freshness ladder from 2.5 s to 15 min per enforcement mode. |
| Evidence | `tatarus-receipt` | Ed25519-signed, hash-chained receipts and RFC 6962 Merkle checkpoints. Dispatch intents, outcomes and reconciliation. A `nexus-symbiote/runtime-receipt/v1` projection that Symbiote's own verifier accepts (tested in CI). |
| Gates 4–8 | `tatarus-engine` | Orchestration: the bytes forwarded are the bytes authorized; a high-impact call is not sent before its intent is durable; refusal (403), outage (503 with `Retry-After`) and `outcome_unknown` (504 with an op id) stay distinct; callers never see policy text. |
| Operator CLI | `tatarusctl` | `canon`, `pin tool`, `receipts verify` (with checkpoint), and `demo`. |

## Quickstart

Prerequisites:
- [rustup](https://rustup.rs). It installs the pinned toolchain from `rust-toolchain.toml` (Rust 1.100.0) on first use.
- git.

No services or network access are needed after the dependencies download.

```bash
git clone https://github.com/aisecnomad/Nexus-TatarusGate.git
```

```bash
cd Nexus-TatarusGate
```

```bash
cargo test --workspace --locked
```

All tests pass, about 210 across 11 crates. Next, run the Engine end to end: real Cedar policy, real taint rules, real signed receipts, with fake inspection, Token Service and backend.

```bash
cargo run -q --locked -p tatarusctl -- demo --out demo-out
```

Expected output (the op id differs on every run):

```text
1. read balance (Z2, sensitive)              -> forwarded (Committed)
2. wire to a sanctioned country              -> 403 policy_denied
3. wire 250.00 (needs approval)              -> held: approval_required [payments::wires-need-approval]
4. same approval, payee swapped              -> 403 approval_void
5. approved wire, backend never answers      -> 504 outcome_unknown op=op_…
6. read an email (Z3 source)                 -> forwarded (Committed)
7. send email to the address in that email   -> held: approval_required [taint::exfiltration, taint::mutation]
```

What each line shows:
- **Step 4:** an approval covers exactly one request. Swapping the payee voids it.
- **Step 5:** a call that was sent and got no answer is never reported as a failure that is safe to retry.
- **Step 7:** an agent that read attacker-controlled mail cannot send data out without a person.

Verify the evidence the demo wrote:

```bash
cargo run -q --locked -p tatarusctl -- receipts verify demo-out/receipts.jsonl --key demo-out/node.pub.pem --checkpoint demo-out/checkpoint.json
```

It ends with `checkpoint: matches` and `verified`. Change any byte of `demo-out/receipts.jsonl`, or delete its last line, and the same command exits 1.

The demo generates the node signing key in memory for each run and never writes it to disk. Only the public key is written.

## How a call is decided

```mermaid
flowchart LR
    A[Agent] --> G1["1–3 Enforcement point<br/>authenticate · verify token · admit"]
    G1 --> G4["4 Validate<br/>strict parse · pins · canonical bytes"]
    G4 --> G5["5 Authorize<br/>Cedar floor → team → advisor<br/>+ zones and taint"]
    G5 --> G6["6 Inspect request<br/>block · hold · redact → back to 4"]
    G6 --> G7["7 Approve and dispatch<br/>H check · WAL intent · mint · send"]
    G7 --> B[(Backend)]
    B --> G8["8 Inspect response and record<br/>taint · signed receipt"]
    G8 --> A
```

Gates 1–3 run in the enforcement point, and gates 4–8 in the Engine (`crates/tatarus-engine`). Nothing reaches a backend before gate 7, and nothing returns before gate 8. If inspection changes a request, the request goes back through gates 4 and 5, so the decision is always made on the bytes that are actually sent.

## Security model in one paragraph

Assume that the most hostile content an agent will ever read has taken over its reasoning. The controls that still hold are:
- what its delegation token allows: single audience, key-bound, at most 60 s, narrowing at every hop;
- what policy allows, evaluated outside the model, where an error is a denial;
- what its taint allows: after reading Z3 content plus sensitive data, no external send without a person;
- what a person approved, bound to the exact request by `H`.

Receipts make all of this auditable after the fact. [`docs/threat-model.md`](docs/threat-model.md) covers this repository's trust boundaries, ranked threats and residual risk.

## Repository layout

```text
crates/
  tatarus-canon       strict JSON, RFC 8785, size tiers, Decimal4
  tatarus-crypto      SHA-256, HMAC, HKDF key derivation, Ed25519, ES256 (aws-lc-rs)
  tatarus-pin         tool / prompt / instruction pins and the pin verifier
  tatarus-token       delegation token profile, key binding, RFC 8693 exchange
  tatarus-policy      Cedar composition, holds, advisor, bundles
  tatarus-dataflow    zones, taint, read leases, provenance, spotlighting
  tatarus-approval    approval digest, entry codes, tickets, throughput
  tatarus-revocation  signed kill list, snapshots, freshness ladder
  tatarus-receipt     receipt chain, Merkle checkpoints, dispatch, v1 projection
  tatarus-engine      gates 4–8 and the caller-facing error taxonomy
  tatarusctl          operator CLI
docs/                 specification, traceability, threat model, decisions
testdata/vectors/     cross-project test vectors (with provenance)
tools/                differential (ECMAScript) and interop (Symbiote) harnesses
```

## Contributing

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`AGENTS.md`](AGENTS.md) (for humans and coding agents alike). Claim work in [issue #1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1) before you start. Report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md).

## Licence

MIT; see [`LICENSE`](LICENSE). The specification's licensing section names Apache-2.0 for the core; the maintainer's decision, recorded in issue #1, is MIT for the project's own code (D-1 in [`docs/work-packages.md`](docs/work-packages.md)).
