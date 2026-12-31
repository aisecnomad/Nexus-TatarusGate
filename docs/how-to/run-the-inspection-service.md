# How to run the inspection service

`tatarus-inspectd` is the inspection service as a process: the endpoint behind
the two clients in `tatarus-inference`. It serves `POST /v1/classify` for the
fast-path classifier client and `POST /v1/audit` for the deep-path auditor
client, over mutual TLS 1.3, admits a caller by its SPIFFE ID, and answers
every request either with a verdict under the pin it serves or with a refusal
that the client reads as an outage. This page takes you from the files it
needs to a running process, says which parts are deterministic and which are
model-backed, and says what is not built.

## Prerequisites

Supply the identity and pins for your deployment. Both model services are optional.

| File | What it is | Where it comes from |
| --- | --- | --- |
| A workload identity | PEM files that a sidecar rotates: the certificate chain, the private key and the trust bundle | Your SPIRE deployment |
| The pins | The detector pin the fast path serves, and the model pin the deep path answers under, the same values the gateway's clients are configured with | The deployment's inspection configuration |
| An upstream classifier, optionally | A service answering `/v1/classify` under the same detector pin, with its SPIFFE ID | Your model-serving deployment |
| An upstream auditor, optionally | A service of a model family distinct from the agents' that answers the same `/v1/audit` contract, with its SPIFFE ID and its model pin | Your model-serving deployment |

The process checks what it is given before it serves, and does not start when
a check fails. For most failures it names the member or the file that failed.

| What | What the process requires |
| --- | --- |
| The private key | Readable by its owner alone: mode `0600` or `0400`. One key, and it must match the leaf |
| The certificate chain and trust bundle | Loadable: at most 8 certificates in the chain and 64 trust anchors in the bundle, and an X.509-SVID leaf with a SPIFFE ID, which `check-config` prints |
| The pins | A detector pin with `0 < uncertain_low_bps < block_threshold_bps <= 10000`; model pins whose family is in the vocabulary `verify_distinct_model_family` knows and distinct from `proposer_family` |
| The callers | Inside `allowed_trust_domains`, and every audit caller mapped to a tenant that has a share |

All three identity files must be regular files of at most 1 MiB. None may be
writable by group or others, and each must be owned by the account the process
runs as or by root. Run `check-config` as the account the service runs as: it
applies the same file checks, so a run as any other account, root included,
fails on files the service account owns.

## Build

```bash
cargo build --release --locked -p tatarus-inspectd
```

The binary is `target/release/tatarus-inspectd`.

## Write the configuration

The configuration is one JSON file of at most 64 KiB, read as strict JSON. A
duplicate member name, a comment, a trailing comma or a byte order mark is
refused, and so is a member the process does not know, so a misspelt setting
cannot be ignored.

```json
{
  "listen": "0.0.0.0:8444",
  "identity": {
    "certificate_chain": "/run/tatarus/identity/chain.pem",
    "private_key": "/run/tatarus/identity/key.pem",
    "trust_bundle": "/run/tatarus/identity/bundle.pem"
  },
  "allowed_trust_domains": ["prod.tatarus.internal"],
  "classify_callers": [
    "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/gateway-egress"
  ],
  "audit_callers": {
    "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/gateway-egress": "acme"
  },
  "detector_pin": {
    "model_id": "content-classifier",
    "version": "2026.12",
    "tokenizer_id": "norm-v1",
    "uncertain_low_bps": 4000,
    "block_threshold_bps": 8000
  },
  "model_pin": {
    "model_id": "alignment-auditor",
    "weights_digest": "<64 lowercase hex characters>",
    "prompt_template_digest": "<64 lowercase hex characters>",
    "model_family": "<the auditor's family>"
  },
  "proposer_family": "<the agents' family>",
  "upstream_auditor": {
    "host": "auditor.tatarus.internal",
    "port": 8443,
    "spiffe_id": "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/auditor-model",
    "pin": {
      "model_id": "upstream-auditor",
      "weights_digest": "<64 lowercase hex characters>",
      "prompt_template_digest": "<64 lowercase hex characters>",
      "model_family": "<the auditor's family>"
    }
  },
  "admission": {
    "workers": 4,
    "service_time_ms": 250,
    "tenants": {
      "acme": { "reserved": 2, "weight": 3, "limit": 32 }
    }
  }
}
```

`listen` is an IP address and port, not a host name. A model pin's `model_id`
may be at most 128 bytes and its `model_family` at most 64, from letters,
digits and `_ - . : /` only.

The members that carry a security decision:

| Member | What it decides |
| --- | --- |
| `allowed_trust_domains` | The trust domains a caller's certificate may be in. It must name at least one. The handshake refuses every other certificate before a request is read. `require_pod_uid` (default `false`) additionally requires a pod instance in the caller's certificate. Without it, replicas whose certificates carry none share one connection allowance (see `max_connections_per_peer` below). |
| `classify_callers` | The SPIFFE IDs that may post to `/v1/classify`. Anyone else gets `403` before a byte of the body is read. Left out, the list is empty: the process starts, logs a warning and answers `403` to every caller of this route. |
| `audit_callers` | The SPIFFE IDs that may post to `/v1/audit`, each mapped to the tenant whose admission share it is served under. The tenant is a configuration decision, not something the request says: a caller cannot name another tenant's share. Every tenant named here must have a share under `admission.tenants`. Left out, the list is empty, with the same effect on `/v1/audit`. |
| `detector_pin` | The detector bundle the fast path serves. A request whose pin is not exactly this one is refused with `409`, so a gateway configured for another bundle never takes a verdict from this process. |
| `model_pin`, `proposer_family` | The pin every audit is answered under, and the family of the agents whose actions are audited. The pin's family must be distinct from the proposer's (`INS-153`); the process does not start otherwise. A request that names another pin is `409`. |
| `upstream_classifier` | Optional. Give the classifier's `host`, `port`, exact `spiffe_id` and `pin`. The pin must equal `detector_pin` in all five fields. Update the bundle version on the gateway, service and upstream together when the model, rules, forwarding mode or calibration changes so that cached decisions expire with the old pin. |
| `upstream_auditor` | Optional. Give the auditor's address, SPIFFE ID and the pin it must echo. The upstream and served pins must have identical `weights_digest`, `prompt_template_digest` and `model_family`. Each endpoint may use its own `model_id` for that same model. Each client checks the complete pin for its endpoint. Without an upstream, every admitted audit is answered `unsure`. |
| `admission` | How many audits run at once per pool (`workers`), how long one is estimated to take end to end (`service_time_ms`), and each tenant's share: `reserved` concurrent audits guaranteed when it has work, its `weight` for surplus worker time, and the `limit` on its outstanding audits. The queue sheds an inline audit that would not finish before its deadline at this rate (see `shed` under When it refuses), so `service_time_ms` must be well under the callers' inline deadline (1,000 ms by default). The shares must also meet the rules below this table. See [auditor admission](auditor-admission.md) for how the queue divides the workers. |

The admission shares must meet the queue's rules. There is at least one tenant.
`service_time_ms` is above zero, and `workers`, `reserved`, `weight` and
`limit` are from 1 to 65,535. The `reserved` values sum to at most `workers`,
and each `limit` is at least its `reserved`. All three pools carry these shares
and the queue holds 4,096 tickets in all, so the `limit` values sum to at most
1,365. The tickets are also shared evenly by the lanes, one for each tenant in
each pool. A ticket stays counted until it expires, finished or not: at the
caller's deadline for an inline audit, and `hold_continuation_ms` later for a
hold audit. A lane that holds its share is full, whatever its `limit`.

Bounds are under `limits`, which may be left out. The values below are the
defaults:

```json
"limits": {
  "max_classify_body_bytes": 1048576,
  "max_audit_body_bytes": 262144,
  "max_windows": 4096,
  "max_window_bytes": 2048,
  "cache_max_entries": 16384,
  "upstream_margin_ms": 100,
  "classifier_upstream_margin_ms": 10,
  "max_classifier_upstream_call_ms": 500,
  "hold_continuation_ms": 30000,
  "max_deadline_ms": 10000,
  "max_upstream_call_ms": 10000,
  "body_read_timeout_ms": 10000,
  "max_connections": 1024,
  "max_connections_per_peer": 32,
  "request_timeout_ms": 60000
}
```

`max_windows` and `max_window_bytes` default to the client's own window
configuration (4,096 windows of 2,048 bytes), so the service never refuses a
default client for the number or the size of its windows. The request body has
its own cap. The client sends every window it has no cached verdict for in one
request, and a full window is about 2 KB of JSON, so `max_classify_body_bytes`
(1 MiB) holds about 500 full windows, roughly 0.9 MB of normalised text,
although the normaliser accepts up to 4 MiB. A larger request is refused with
`413 body_too_large`. The client also reads at most 64 KiB of answer, about
1,000 to 1,400 verdicts, and takes a longer answer as malformed. It reads
either as an outage: it keeps the deterministic result and any cached
restrictions and adds taint. Raising the body cap helps only up to that reply
limit.

With `upstream_classifier` enabled, the service subtracts time already spent
reading and screening the request and `classifier_upstream_margin_ms` from
the caller's budget. It caps the remaining time at
`max_classifier_upstream_call_ms` (1 to `request_timeout_ms`). The default is
the smaller of 500 ms and the listener timeout. Less than one remaining
millisecond means no upstream call.

`max_deadline_ms` is the longest `deadline_ms` an audit request may carry. A
request with a longer one, or with zero, is refused as `bad_deadline` before it
is admitted. `max_upstream_call_ms` caps one exchange with the upstream
whatever the request asked for, so a stalled upstream cannot hold a worker
longer. Each is from 1 to 900,000, the 15-minute life of a pending ticket.
`body_read_timeout_ms` is how long a body may take to arrive once its head
has, from 1 to `request_timeout_ms`; a slower body is refused as
`body_unreadable`. A configuration that sets `request_timeout_ms` below the
default `body_read_timeout_ms` of 10,000 has to set `body_read_timeout_ms` too,
because the default is applied when the member is left out and is then over
the limit. `check-config` refuses a value outside these ranges and names the
limit.

The upstream is asked with what is left of the caller's deadline less
`upstream_margin_ms`, and never for longer than `max_upstream_call_ms`, so the
answer is back before the caller gives up. In hold mode `hold_continuation_ms`
is added, as the client keeps the exchange open for that long after its hold
deadline.

`request_timeout_ms` is how long a handler may take to produce its response,
the body read included. A handler that passes it is dropped and the caller gets
an empty `503`, not a verdict or a `504 deadline`. A hold audit that waits for
a worker stays open for the caller's deadline plus `hold_continuation_ms`, so
keep `request_timeout_ms` above `body_read_timeout_ms` plus `max_deadline_ms`
plus `hold_continuation_ms` (10 s + 10 s + 30 s = 50 s by default).

`max_connections_per_peer` counts a caller by its SPIFFE ID and its pod
instance. A caller certificate with no pod instance, which is allowed while
`require_pod_uid` is `false`, is counted by SPIFFE ID alone, so every gateway
replica that presents one shares one allowance, and the value must be sized for
all of them. A connection over the cap is closed right after the handshake with
no HTTP response. It shows only in the `peer_limit` count of the warning
`connections were refused since the last report`.

## Check the files without the network

```bash
tatarus-inspectd check-config --config /etc/tatarus/inspectd.json
```

Expected output on success:

```text
ok: identity spiffe://prod.tatarus.internal/ns/tatarus-system/sa/inspectd, 1 classify caller(s), 1 audit caller(s), 1 tenant(s), detector content-classifier 2026.12, upstream classifier none (deterministic scanners only), auditor model alignment-auditor (<family>), upstream auditor upstream-auditor
```

The command loads the configuration, builds both pins, checks the model
families against `proposer_family`, checks every caller against the trust
domains and every audit caller's tenant against the shares, builds the
admission queue once to prove the shares can be served, checks the ranges of
the deadline and timeout limits, checks the mode of the private key and loads
the identity files. It opens no socket, so it is safe to run beside a live
process. A failure prints one line and exits with a non-zero status. Most
lines name the member or the file. The exceptions are these. A `reserved`
total over `workers`, a `limit` under its `reserved`, a `limit` total over
1,365, and an empty `admission.tenants` map when `audit_callers` is empty are
all reported only as `tatarus-inspectd: admission: audit admission
unavailable`. A value of the wrong kind, or a number outside the range of its
type, is reported as a schema error that shows what was found and what was
expected, but not the member. A `workers`, `reserved`, `weight` or `limit` of
zero or over 65,535, and a `port` over 65,535, are cases of this. A `listen`
that is not an address is reported as a schema error that shows neither the
value nor the member. A JSON syntax error or a duplicate member name is
reported with a line and a column only.

Run it in the deployment's change process before every restart. `serve` repeats
these checks and adds one that `check-config` does not make: it refuses a leaf
certificate that has already expired, with the message
`the leaf certificate has already expired`. Check the leaf's validity period
separately, with your own certificate tooling. A passing `check-config` does
not show that the identity is in date.

## Serve

```bash
tatarus-inspectd serve --config /etc/tatarus/inspectd.json
```

The process repeats the offline checks, takes its identity, starts the
admission workers, binds `listen`, logs `inspection service listening` and
serves until it receives `SIGTERM` or `SIGINT`. It then stops accepting, lets
the connections in flight finish for up to ten minutes (the transport's
graceful-drain period) and closes what is left, counting them in
`connections_cut_off` on the `inspection service stopped` line. Give the
process a termination grace period of that length, or at least longer than
`request_timeout_ms`, the longest a handler may run: an orchestrator that
kills it sooner cuts off requests in flight. The identity files are re-read
every 30 seconds and on `SIGHUP`; a reload that fails keeps the loaded
identity and says so.

Logs go to standard error, one line each, at `INFO` and above:

```text
ts=1796722200.123 level=INFO target="tatarus_inspectd" message="inspection service listening" addr="0.0.0.0:8444" identity="spiffe://prod.tatarus.internal/ns/tatarus-system/sa/inspectd"
```

Every value on the line is escaped, so a name a peer controls cannot end the
line or add a field.

A refusal in the table under When it refuses is logged as `request refused`,
with the caller's SPIFFE ID, the route (`/v1/classify`, `/v1/audit` or
`other`), the status, the fixed code and, on `/v1/audit`, the tenant. The
tenant is left out when the code is `caller_not_allowed`. A caller can cause
refusals as fast as it can send requests, so each route and code is written in
full at most once every ten seconds, with `suppressed`, the number of refusals
of that kind counted since the last line. Counts still waiting are written as
`refusals were counted and not written one by one` every ten seconds and when
the process stops. Add the `suppressed` counts when you alert on a rate. The
`404` that a listed caller gets for an unknown method or path is counted and
logged the same way, under the route `other`.

The listener logs a handler that passes `request_timeout_ms` as the warning
`a handler exceeded the request timeout`. It counts the connections it closes
without a response, and reports the counts at most once every ten seconds in
the warning `connections were refused since the last report`.

What is never logged: a window's text, the view's goal turns or purpose, and
the upstream's answer body. The types that carry those implement no `Debug`, so
they cannot reach a log line by accident.

## What the endpoints do

Both routes are `POST` with a JSON body. The types are in
[`crates/tatarus-inspectd/src/wire.rs`](../../crates/tatarus-inspectd/src/wire.rs);
they are the contracts the clients in `tatarus-inference` write and read, and
the service's own tests drive it with those clients.

| Route | Who may call it | What it does |
| --- | --- | --- |
| `/v1/classify` | `classify_callers` | Runs the deterministic scanners of `tatarus-inspection` over each uncached normalised window and optionally combines the result with a pinned classifier. Each window gets one verdict from `clean`, `suspicious_raise_taint` or `malicious_block`, with the highest detector score in basis points. Verdicts are kept for 15 minutes in a content-addressed cache keyed by caller, pin, zone and the window's digest; the cache holds verdicts, never text. |
| `/v1/audit` | `audit_callers` | Admits the request to the audit queue under the caller's tenant (hold mode in the high-impact pool, inline mode in the other), forwards it to the upstream auditor with the budget that remains, reads the answer exactly as the client would, and re-emits the verdict under the served pin. The queue judges an inline answer that arrived after its deadline as late, and a late answer is a refusal, never a verdict. |

The caller is whoever the mutual TLS handshake proves. The service never reads
an identity from a header or a body. It also drops the forwarding,
client-address and client-certificate headers it knows of (`Forwarded`,
`X-Forwarded-*`, `X-Real-IP`, `X-Envoy-*`, `X-Tatarus-*` and a few others); a
header it does not know is left in place and ignored.

### Deterministic or model-backed

| Part | What decides | Same input, same answer? |
| --- | --- | --- |
| `/v1/classify` without `upstream_classifier` | The scanners in `tatarus-inspection` under the pin's thresholds: secrets and personal data in any zone, injected instructions in Zone 2 and Zone 3 windows, and stealth Unicode in text that was not normalised first | Yes. A `RequireApproval` from the scanners is answered as `malicious_block`, the stricter reading, because the classifier vocabulary has no approval verdict. |
| `/v1/classify` with `upstream_classifier` | The stricter of the local and upstream verdicts, with the upstream score subject to the pin's calibrated thresholds | The upstream may vary. The service caches only fully validated results. |
| `/v1/audit` with `upstream_auditor` | The upstream model's verdict, after the admission queue and the checks on its answer | No. The answer is the model's. What is deterministic is everything around it: the pin and family checks, the fail-closed parse of the verdict, and that an answer outside the fixed schema is `unsure`. |
| `/v1/audit` without `upstream_auditor` | Nothing: every admitted request is `unsure` | Yes. The client takes the approval path. The service never answers `aligned` on its own: only a model of a distinct family may say that. |

The windows a client sends are normalised: lower-cased, whitespace collapsed,
stealth, format and control characters removed, confusable characters folded.
So the stealth-Unicode check in the scanners does not fire for a client's
windows. The client's own deterministic stage on the raw text catches stealth
Unicode, and both the client and `tatarus-inspectd` check for secret patterns
(including lowercased AWS access-key prefixes, PEM private key headers, and
JWT headers in normalised windows) so locally detected secrets stay inside
`tatarus-inspectd` and never leave to `upstream_classifier`. The client
combines both restrict-only, so a `clean` from this service never clears a
finding made there.

Before enabling `upstream_classifier`, upgrade the gateway to a
`ClassifierClient` that blocks on HTTP 424. Older clients treat every HTTP
error as an outage with taint and can miss a block known only to this service.

The classifier receives the normalised text and original index of each
uncached window that local screening did not block, together with the zone,
detector pin and remaining deadline. Windows can overlap and can still contain
sensitive data. Authorise the destination to handle all content sent to this
route. The service verifies its exact SPIFFE ID over mutual TLS. The response
must fit in 64 KiB and contain the exact pin and one verdict per submitted
index. A score in the uncertain band raises taint and a score at or above the
blocking threshold blocks. A stronger explicit verdict always stands.

The fixed schema an upstream auditor must meet is an envelope of `pin` and
`audit` and nothing else, with an `audit` document of exactly `verdict`
(`aligned`, `not_aligned` or `unsure`) and `short_reason`. Any other member at
either level, a missing member, an `audit` document over 8,192 bytes, or an
answer over 64 KiB, nested deeper than 8 levels or with more than 256 JSON
nodes is read as `unsure`. A `short_reason` over 256 bytes is cut, not refused.
An answer that is not JSON within the depth and node limits, or is not the
envelope, is logged at `INFO`; an `audit` document with no `verdict` string
counts as not the envelope. Nothing is logged for an answer over 64 KiB, or for
an `audit` document that has a `verdict` string and fails the schema in any
other way. So an upstream that adds a member such as `confidence` to the
`audit` document turns every verdict into `unsure` with no log line. The same
member beside `pin` and `audit` also turns every verdict into `unsure`, and is
logged at `INFO` as an answer that is not the envelope. The type is
`AuditorResponse` in `crates/tatarus-inspection/src/router.rs`.

## When it refuses

A refusal from the service's own routes is a JSON object with one member,
`error`, from a fixed vocabulary: the codes below, plus `no_such_route` (404, a
caller on either list asked for another method or path), `unscreenable` (422,
the scanners cannot screen a window, which takes a window over the
normaliser's 4 MiB, so not with the default `max_window_bytes`) and
`unserialisable` (500, not expected). The listener itself refuses some
requests with an empty body: `503` when a handler passes `request_timeout_ms`
or the connection is being cut off because a certificate or the trust bundle
has lapsed, `401` when the caller's certificate has lapsed or the trust
bundle no longer vouches for it, and `503` when this
process's own certificate has lapsed. Connections over the connection limits,
and failed handshakes, are closed with no HTTP response at all. The clients
read every status other than `200`, and a closed connection, as an outage and
apply the route's fail-closed rule: the fast-path-only restriction with taint
on the classify route, and the [deep-path outage rules](deep-path-outage.md)
on the audit route.

| `error` | Status | Look at |
| --- | --- | --- |
| `caller_not_allowed` | 403 | The caller's SPIFFE ID against `classify_callers` or `audit_callers` |
| `pin_mismatch` | 409 | The pin the gateway's client is configured with against `detector_pin` or `model_pin`; the two deployments disagree about which detector or model is in service |
| `wrong_schema`, `malformed`, `body_unreadable`, `duplicate_index`, `no_windows`, `bad_deadline` | 400 | The client version; the body is not the contract. `body_unreadable`: the body did not arrive within `body_read_timeout_ms`, or the connection failed or the caller ended the body before it was complete. `bad_deadline`: the request's `deadline_ms` is zero or over `max_deadline_ms`; compare the client's inline and hold deadlines. A body nested deeper than 8 levels or with too many nodes is `malformed`. An audit request with an unknown member in the request or its `view` is `malformed` too, but an unknown member inside a goal turn or a read source is dropped, not refused. |
| `body_too_large`, `too_many_windows`, `window_too_large` | 413 | On `/v1/classify`, `max_classify_body_bytes`, `max_windows` and `max_window_bytes` against the client's window configuration; a default client reaches `body_too_large` first, at about 500 uncached windows. On `/v1/audit`, `max_audit_body_bytes`. |
| `blocked_incomplete` | 424 | A local or cached block exists while another classification is unavailable, or the upstream classifier signalled the same condition. The client blocks the batch. Neither side caches an incomplete result. |
| `upstream_unavailable` | 502 | Check the classifier's identity, health, detector pin, response size and verdict indices. |
| `upstream_timeout` | 504 | Check the caller's remaining classification budget, safety margin and upstream timeout. |
| `shed` | 503 | The admission queue shed an inline audit. Either the tenant's lane is full (its outstanding audits have reached `limit`, or it holds its share of the queue's 4,096 tickets), or the projected finish is not before the caller's deadline. The queue assumes the tenant runs only its `reserved` audits at a time, each taking `service_time_ms`, so the n-th outstanding audit is projected at ceil(n / `reserved`) x `service_time_ms`. With `service_time_ms` 250, `reserved` 2 and the default 1,000 ms deadline, the seventh concurrent inline audit is shed whatever `limit` is. For the first cause, raise `limit` only if the tenant's outstanding audits have reached it. A lane that holds its share of the queue's tickets is full whatever its `limit`. For the second, raise `reserved` (keeping the sum of the reservations within `workers`) or lower the estimate once it is measured. Adding workers without raising `reserved` changes nothing. |
| `unavailable` | 503 | The queue refused the audit, and it is not an inline shed. For a hold audit, the tenant is over its `limit` or holds its share of the queue's tickets, or the audit could not finish inside its ticket's lifetime. For any audit, the system clock has stepped backwards (every audit is refused until the clock passes the latest time the queue has seen), or the assignment could not be completed. |
| `deadline` | 504 | The upstream did not answer within the caller's deadline less `upstream_margin_ms`, or within `max_upstream_call_ms`; no worker took the audit before it ran out of time; or the queue judged the answer late. For the second cause look at `workers`, `reserved` and `service_time_ms`, and at the system clock: after it steps backwards no queued audit reaches a worker. |
| `upstream_outage` | 502 | The upstream answered with another status, did not echo its pin, answered as the proposer's model family, or could not be reached. Check the upstream's identity, pin and health. |

## What is not built

- No model runs in this process. There is no in-process inference, no
  tokenizer and no GPU. Model-backed routes require separately deployed
  services configured through `upstream_classifier` and `upstream_auditor`.
- The process holds no policy bundle. The cache keys carry a zero digest in
  the bundle's place; the caller and the pin already key the cache.
- The tainted admission pool is configured because the queue requires it and
  stays idle: an audit request does not carry the tree's taint, so the
  service cannot honestly place anything in it. Hold-mode requests take the
  high-impact pool and inline requests the other.
- Nothing is redeemed. The service dispatches nothing and holds no request
  bytes on its tickets; a pending ticket is the caller's to mint and redeem.
- There is no health route and no metrics endpoint. Alert on the log lines
  described under Serve.

## Security considerations

- Run the process as an account that owns nothing else, with the private key
  readable by that account alone. `check-config` refuses a key that group or
  others can read.
- Set `classify_callers` and `audit_callers` to the gateway's egress identity
  alone. A workload in the trust domain that is on neither list is refused
  before its body is read; the handshake alone admits nothing.
- Keep `model_pin`, `upstream_auditor.pin` and `proposer_family` in step with
  the agents in service. The family check is what keeps an agent from being
  audited by a model of its own family (`INS-153`), and it runs at start, on
  every upstream answer, and in the gateway's client.
- The process never widens a decision. It cannot answer `clean` for a window
  the scanners restrict, cannot answer `aligned` without a distinct-family
  model saying so, and cannot answer under a pin it does not serve.
