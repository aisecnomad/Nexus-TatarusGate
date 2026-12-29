# How to give a team a Rego advisor

A team that keeps its rules in Rego runs an Open Policy Agent (OPA) beside the
Engine. The Engine asks it about a call that Cedar would let through, and the
advisor can deny the call or hold it for approval. It can never permit one
(`POL-031`).

`tatarus-advisor-opa` is the adapter between the Engine and OPA's Data API
(`RMP-048`). This page shows the contract a policy must meet, how to start OPA
for it, how to hand the adapter to an Engine, and what each failure does to a
call.

It is evaluation grade. `tatarus-extproc-server` starts this adapter from the
`opa` section of the file that `--security-adapters` names, and its Engine
then consults the advisor. Started with `--evaluation-adapters` instead, it
consults none. CI runs the adapter against a live OPA, but no test runs the
server with one ([OA1](../kernel/known-limits.md#tatarus-advisor-opa)). The
Rust under [Hand it to an Engine](#hand-it-to-an-engine) is for an Engine you
build yourself from the crates. Read `OA1` to `OA13` first.

## The contract

For each consultation the adapter sends one request on a Unix socket:

```text
POST /v1/data/tatarus/advisor/decision?strict-builtin-errors=true
Content-Type: application/json

{"input":<decision input>}
```

The adapter adds `strict-builtin-errors=true` itself. Without it OPA treats a
built-in function that fails as an undefined value, and a deny rule that
could not be evaluated would fall through to `allow`.

The decision input is the document the Engine evaluated, in the layout
`tatarus-policy/decision-input/2`. Its SHA-256 is the `input_digest` of the
permit. The following fields are part of that digest.

| In Rego | What it is |
| --- | --- |
| `input.dispatch` | The tree, operation, audience, Registry version and digest, policy version digest and final request digest. A policy simulation without a dispatch carries `null`. |
| `input.principal` | The workload: `id`, `entry`, `trust_tier`, `autonomy_level` |
| `input.action` | The kind of call |
| `input.resource` | The tool: `namespace`, `backend`, `name`, `classes`, `effect`, `agentic`, `server_trust_tier` |
| `input.context` | The user (`sub`), the call's arguments (`input`), the task scope, the tree's taint, the mode and the rules already approved |

The Engine sets `input.context.task_grant` from the verified grant. The object
contains the subject digest, matching clauses as canonical JSON strings and
a `covered` flag. Absence of a grant gives a null digest, an empty clause
set and `covered: false`. The Engine still enforces the task floor even when
the advisor allows the call.

Deploy the example Rego policy and matching Engine together. The policy
denies a request in an unknown format. Review the new fields before sending
them to an advisor because a clause can contain sensitive values.

The rule at the path must have one of these values:

```json
{"decision":"allow"}
{"decision":"deny"}
{"decision":"deny","rule":"opa::no-refunds-at-night"}
{"decision":"require_approval","rule":"opa::large-recipient","approvers":"self","approver_count":1}
{"decision":"require_approval","rule":"opa::large-recipient","approvers":"group","group":"finance-approvers","rota":"finance-oncall","approver_count":2}
```

Anything else denies the call with `policy_error` (`POL-035`, `POL-036`): a
value in another spelling, a member the contract does not have, a
member that is `null`, a `require_approval` without a rule, approvers or a
count of 1 or 2, two approvers of `"self"`, and a rule whose owner is not the
one the adapter is configured with. `allow` means the advisor has no objection
and nothing more.

## Write the policy

Start from [`rego/advisor.rego`](../../crates/tatarus-advisor-opa/rego/advisor.rego).
For `issue_refund`, the example denies blocked notes first. It requires exactly
one supported amount field in `input.context.input`. The tool schema determines
which representation the Engine projects.

| Field | Projected value for USD 500 |
| --- | --- |
| `amount_usd` | `{"__extn":{"fn":"decimal","arg":"500.0000"}}` |
| `amount_usd_cents` | `50000` |
| `amount_cents` (legacy) | `50000` |

The USD field uses Cedar's nonnegative decimal representation with four
fractional digits. Cents must be nonnegative safe integers. A missing,
invalid or ambiguous amount denies the call with `opa::invalid-refund-amount`.
Remove duplicate aliases before deploying this policy. Verify the projected
input against the registered schema. At USD 500 or more, `opa::large-refund`
requires two people from `finance-approvers` on the `finance-oncall` rota.
Below that threshold the advisor raises no objection.

Follow these rules when adapting the policy.

1. **End the chain with a value.** A rule that is undefined for an input gives
   an answer with no result, and that denies the call. A path that names no
   rule denies every call the advisor is asked about.
2. **One rule, one `else` chain.** If two bodies of a complete rule match, OPA
   answers with an error and the call is denied.
3. **Name rules under the advisor's own owner.** A rule id is
   `<owner>::<name>`. Choose an owner (here `opa`) that no Cedar policy of the
   platform floor or of a team uses, and configure the adapter with it. The
   adapter refuses a rule with another owner, so the advisor cannot name a
   rule of the floor and be satisfied by an approval given for that
   ([OA7](../kernel/known-limits.md#tatarus-advisor-opa)).

4. **Say what a missing member means.** In Rego a condition over a member
   the input does not have is false. A refund with no `note` still reaches
   the amount checks. The explicit `not refund_cents` branch denies a
   refund when the policy cannot establish its amount. A built-in function
   that fails, such as a date that does not parse, is an error and denies the
   call ([OA10](../kernel/known-limits.md#tatarus-advisor-opa)).
5. **Check `input.format` first.** A new layout of the decision input has a
   new `format`. A policy that read it with the old member names would find
   nothing to object to.

Test the policy with `opa test` before you deploy it. The Engine cannot tell
a rule that does not match from a rule that is wrong.

The team still needs a Cedar permit for its routes (`POL-032`). The advisor is
asked only about a call Cedar permits or holds.

## Start OPA

```bash
opa run --server --disable-telemetry --log-level error \
  --addr unix:///run/tatarus/opa/opa.sock --unix-socket-perm 660 advisor.rego
```

| Requirement | Why |
| --- | --- |
| OPA runs as its own account, and no other workload runs as it | The adapter asks only a listener that runs as the configured account. That account is all it checks. |
| OPA's group is one the Engine's account is in, and nobody else | OPA creates its socket with mode `755` unless told otherwise, and connecting needs write permission, so an Engine under another account cannot connect and every call is a `503`. `--unix-socket-perm 660` lets the group connect. Do not run the Engine as OPA's account to get round it: the check on the listener's account would then say nothing. |
| The socket's directory is owned by OPA's account, with that group, mode `0750` | Whoever can replace the socket can stand in for the advisor only if they also run as that account, and the adapter does not check the directory ([OA5](../kernel/known-limits.md#tatarus-advisor-opa)). |
| `--disable-telemetry` | OPA otherwise reports to its vendor on start. |
| No TCP listener | The Data API has no authentication of its own here, and a process that can change OPA's policy over it can remove the team's restrictions. |
| Decision logs go somewhere you would send the call's arguments | The request carries the full decision input, including the arguments of the call ([OA6](../kernel/known-limits.md#tatarus-advisor-opa)). |

## Hand it to an Engine

```rust
use tatarus_advisor_opa::{DecisionPath, OpaAdvisor, OpaConfig};
use tatarus_core::Namespace;
use tatarus_net::PeerCredPolicy;

let advisor = OpaAdvisor::start(OpaConfig::local(
    "/run/tatarus/opa/opa.sock",
    PeerCredPolicy { uid: opa_uid, gid: None },
    DecisionPath::parse("/v1/data/tatarus/advisor/decision")?,
    Namespace::parse("opa")?,
))?;
```

`OpaAdvisor` implements `tatarus_engine::PolicyAdvisorPort`. Build the
`DecisionEngine` with `.with_advisor(true)` and pass the adapter to
`evaluate_call` in place of `NoOpAdvisor`. Whether the advisor is consulted is
configuration of the Engine and not something a request can turn off.
`OpaConfig::local` sets the 5 ms deadline of an advisor on
the same host (`POL-033`). A `deadline` from 1 ms to 50 ms may be set, and one
outside that range is refused at start. So is the rule owner `platform`.

The deadline is the advisor's: it starts when the request is ready to send.
Writing the decision input as a document comes first, and takes time in
proportion to the call's arguments. A document over `max_input_bytes` (128 KiB
unless set, 4 MiB at most) is not sent, and the call is denied
([OA11](../kernel/known-limits.md#tatarus-advisor-opa)).

`consult` blocks the calling thread until the answer or the deadline
([OA2](../kernel/known-limits.md#tatarus-advisor-opa)). In an asynchronous
service, call the Engine from a blocking task. Threads that share one Engine
share it as `tatarus_engine::SharedEngine`, each with its own clone of the
adapter. Their calls then wait for OPA side by side, and the Engine is held only
to count them. The processing server does this.

## What each failure does

| What happened | The call |
| --- | --- |
| No answer inside the deadline | `503` with `Retry-After` (`POL-034`). Not forwarded. |
| No socket, nothing listening, the listener runs as another account, the Engine may not connect to the socket, or the connection ended before the whole answer | `503`. Not forwarded. |
| OPA answers `429`, `502`, `503` or `504` | `503`. Not forwarded. |
| Any other status, bytes that are not HTTP, a body that is not the contract's, an undefined rule, an answer over 4,096 bytes | Deny, `policy_error`. |
| The policy fails to evaluate: two rule bodies that disagree, a built-in function that fails | OPA answers `500`. Deny, `policy_error`. |
| A decision input with no canonical form (a fraction, an integer beyond 2^53 - 1), or one over the input limit | Deny, `policy_error`. OPA is not asked. |

No failure is read as `allow`.

## Verify it

```bash
cargo test --locked -p tatarus-advisor-opa
```

runs the adapter against a scripted server on a Unix socket, and through the
real `DecisionEngine`: the document sent hashes to the permit's input digest,
each answer of the contract, some fifty answers that are not, an answer just
inside the deadline and one just after it, the input limit, and each outage.

The [Linux FIPS candidate](release-2-capability-pack.md) runs the four live
tests with OPA 1.4.2. Run them against your own version before upgrading
([OA8](../kernel/known-limits.md#tatarus-advisor-opa)).

```bash
TATARUS_OPA_BIN=/path/to/opa cargo test --locked -p tatarus-advisor-opa --test live_opa -- --ignored --nocapture
```

This starts OPA with the example policy and checks the three decisions, an
undefined rule, a rule that fails to evaluate, a deny rule whose built-in
function fails, and a stopped OPA. It prints
the latency of 200 consultations. On the development container, with OPA 1.4.2
and a debug build, the 99th percentile was 1.6 ms. That is one machine and one
policy, and not a measurement of yours.
