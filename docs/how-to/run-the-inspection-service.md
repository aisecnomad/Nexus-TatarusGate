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

You need three things, each produced by a step this page does not repeat.

| File | What it is | Where it comes from |
| --- | --- | --- |
| A workload identity | PEM files that a sidecar rotates: the certificate chain, the private key and the trust bundle | Your SPIRE deployment |
| The pins | The detector pin the fast path serves, and the model pin the deep path answers under, the same values the gateway's clients are configured with | The deployment's inspection configuration |
| An upstream auditor, optionally | A service of a model family distinct from the agents' that answers the same `/v1/audit` contract, with its SPIFFE ID and its model pin | Your model-serving deployment |

The process checks what it is given before it serves, and does not start when
a check fails. It names the member or the file that failed.

| What | What the process requires |
| --- | --- |
| The private key | Readable by its owner alone: mode `0600` or `0400` |
| The certificate chain and trust bundle | Loadable, with a SPIFFE ID in the leaf; it is printed by `check-config` |
| The pins | A detector pin with `0 < uncertain_low_bps < block_threshold_bps <= 10000`; model pins whose family is in the vocabulary `verify_distinct_model_family` knows and distinct from `proposer_family` |
| The callers | Inside `allowed_trust_domains`, and every audit caller mapped to a tenant that has a share |

## Build

```bash
cargo build --release --locked -p tatarus-inspectd
```

The binary is `target/release/tatarus-inspectd`.

## Write the configuration

The configuration is one JSON file. A member the process does not know is an
error, so a misspelt setting cannot be ignored.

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

The members that carry a security decision:

| Member | What it decides |
| --- | --- |
| `allowed_trust_domains` | The trust domains a caller's certificate may be in. The handshake refuses every other certificate before a request is read. `require_pod_uid` (default `false`) additionally requires a pod instance in the caller's certificate. |
| `classify_callers` | The SPIFFE IDs that may post to `/v1/classify`. Anyone else gets `403` before a byte of the body is read. |
| `audit_callers` | The SPIFFE IDs that may post to `/v1/audit`, each mapped to the tenant whose admission share it is served under. The tenant is a configuration decision, not something the request says: a caller cannot name another tenant's share. Every tenant named here must have a share under `admission.tenants`. |
| `detector_pin` | The detector bundle the fast path serves. A request whose pin is not exactly this one is refused with `409`, so a gateway configured for another bundle never takes a verdict from this process. |
| `model_pin`, `proposer_family` | The pin every audit is answered under, and the family of the agents whose actions are audited. The pin's family must be distinct from the proposer's (`INS-153`); the process does not start otherwise. A request that names another pin is `409`. |
| `upstream_auditor` | Optional. Give the auditor's address, SPIFFE ID and the pin it must echo. The upstream and served pins must have identical `weights_digest`, `prompt_template_digest` and `model_family`. Each endpoint may use its own `model_id` for that same model. Each client checks the complete pin for its endpoint. Without an upstream, every admitted audit is answered `unsure`. |
| `admission` | How many audits run at once per pool (`workers`), how long one is estimated to take end to end (`service_time_ms`), and each tenant's share: `reserved` concurrent audits guaranteed when it has work, its `weight` for surplus worker time, and the `limit` on its outstanding audits. The queue sheds an inline audit that would finish after its deadline at this rate, so `service_time_ms` must be well under the callers' inline deadline (1,000 ms by default). See [auditor admission](auditor-admission.md) for how the queue divides the workers. |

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
  "hold_continuation_ms": 30000,
  "max_connections": 1024,
  "max_connections_per_peer": 32,
  "request_timeout_ms": 60000
}
```

`max_windows` and `max_window_bytes` default to the client's own window
configuration. The client sends all uncached windows in one request. Overlap
and JSON encoding count toward the separate 1 MiB body limit, so even a batch
of valid windows can receive `413`. The client also limits the encoded reply
to 64 KiB. If either limit is exceeded, it keeps the deterministic result
and any cached restrictions and adds taint.

The upstream is asked with the caller's deadline less `upstream_margin_ms`, so the
answer is back before the caller gives up; in hold mode `hold_continuation_ms`
is added, as the client keeps the exchange open for that long after its hold
deadline.

## Check the files without the network

```bash
tatarus-inspectd check-config --config /etc/tatarus/inspectd.json
```

Expected output on success:

```text
ok: identity spiffe://prod.tatarus.internal/ns/tatarus-system/sa/inspectd, 1 classify caller(s), 1 audit caller(s), 1 tenant(s), detector content-classifier 2026.12, auditor model alignment-auditor (<family>), upstream auditor upstream-auditor
```

The command loads the configuration, builds both pins, checks the model
families against `proposer_family`, checks every caller against the trust
domains and every audit caller's tenant against the shares, builds the
admission queue once to prove the shares can be served, checks the mode of the
private key and loads the identity files. It opens no socket, so it is safe to
run beside a live process. A failure prints one line that names the member or
the file and exits with a non-zero status. Run it in the deployment's change
process before every restart, since the same checks run again when the process
starts.

## Serve

```bash
tatarus-inspectd serve --config /etc/tatarus/inspectd.json
```

The process repeats the offline checks, takes its identity, starts the
admission workers, binds `listen`, logs `inspection service listening` and
serves until it receives `SIGTERM` or `SIGINT`. It then stops accepting, lets
the connections in flight finish for the transport's graceful-drain period and
closes what is left. The identity files are re-read every 30 seconds and on
`SIGHUP`; a reload that fails keeps the loaded identity and says so.

Logs go to standard error, one line each, at `INFO` and above:

```text
ts=1796722200.123 level=INFO target="tatarus_inspectd" message="inspection service listening" addr="0.0.0.0:8444" identity="spiffe://prod.tatarus.internal/ns/tatarus-system/sa/inspectd"
```

Every value on the line is escaped, so a name a peer controls cannot end the
line or add a field. A refusal is logged with the caller's SPIFFE ID, the
route, the status and the fixed code. What is never logged: a window's text,
the view's goal turns or purpose, and the upstream's answer body. The types
that carry those implement no `Debug`, so they cannot reach a log line by
accident.

## What the endpoints do

Both routes are `POST` with a JSON body. The types are in
[`crates/tatarus-inspectd/src/wire.rs`](../../crates/tatarus-inspectd/src/wire.rs);
they are the contracts the clients in `tatarus-inference` write and read, and
the service's own tests drive it with those clients.

| Route | Who may call it | What it does |
| --- | --- | --- |
| `/v1/classify` | `classify_callers` | Runs the deterministic scanners of `tatarus-inspection` over each normalised window under the served detector pin and answers one verdict per window: `clean`, `suspicious_raise_taint` or `malicious_block`, with the highest detector score in basis points. Verdicts are kept for 15 minutes in a content-addressed cache keyed by caller, pin, zone and the window's digest; the cache holds verdicts, never text. |
| `/v1/audit` | `audit_callers` | Admits the request to the audit queue under the caller's tenant (hold mode in the high-impact pool, inline mode in the other), forwards it to the upstream auditor with the budget that remains, reads the answer exactly as the client would, and re-emits the verdict under the served pin. The queue judges an inline answer that arrived after its deadline as late, and a late answer is a refusal, never a verdict. |

The caller is whoever the mutual TLS handshake proves. Nothing in a header or
body names the caller, and any header that claims an identity is dropped.

### Deterministic or model-backed

| Part | What decides | Same input, same answer? |
| --- | --- | --- |
| `/v1/classify` | The scanners in `tatarus-inspection`: secrets, personal data, stealth Unicode and injected instructions, under the pin's thresholds | Yes. There is no model behind this route. A `RequireApproval` from the scanners is answered as `malicious_block`, the stricter reading, because the classifier vocabulary has no approval verdict. |
| `/v1/audit` with `upstream_auditor` | The upstream model's verdict, after the admission queue and the checks on its answer | No. The answer is the model's. What is deterministic is everything around it: the pin and family checks, the fail-closed parse of the verdict, and that an answer outside the fixed schema is `unsure`. |
| `/v1/audit` without `upstream_auditor` | Nothing: every admitted request is `unsure` | Yes. The client takes the approval path. The service never answers `aligned` on its own: only a model of a distinct family may say that. |

The windows a client sends are normalised (lower-cased, whitespace collapsed).
Secret formats with a case-sensitive prefix are found by the client's own
deterministic stage on the raw text; the client combines both restrict-only,
so a `clean` from this service never clears a finding made there.

## When it refuses

A refusal is a JSON object with one member, `error`, from a fixed vocabulary.
The clients read every status other than `200` as an outage and apply the
route's fail-closed rule: the fast-path-only restriction with taint on the
classify route, and the [deep-path outage rules](deep-path-outage.md) on the
audit route.

| `error` | Status | Look at |
| --- | --- | --- |
| `caller_not_allowed` | 403 | The caller's SPIFFE ID against `classify_callers` or `audit_callers` |
| `pin_mismatch` | 409 | The pin the gateway's client is configured with against `detector_pin` or `model_pin`; the two deployments disagree about which detector or model is in service |
| `wrong_schema`, `malformed`, `body_unreadable`, `duplicate_index`, `no_windows`, `bad_deadline` | 400 | The client version; the body is not the contract |
| `body_too_large`, `too_many_windows`, `window_too_large` | 413 | `limits` against the client's window configuration |
| `shed` | 503 | The admission queue shed an inline audit: the tenant's lane is full or the answer would miss its deadline at `service_time_ms`. Raise the tenant's `limit` or `reserved`, add workers, or lower the estimate once it is measured. |
| `unavailable` | 503 | The queue refused: the tenant is over its `limit`, a hold audit could not finish inside its ticket's lifetime, or the assignment could not be completed |
| `deadline` | 504 | The upstream did not answer within the caller's deadline less `upstream_margin_ms`, or the queue judged the answer late |
| `upstream_outage` | 502 | The upstream answered with another status, did not echo its pin, answered as the proposer's model family, or could not be reached. Check the upstream's identity, pin and health. |

## What is not built

- No model runs in this process. There is no in-process inference, no
  tokenizer and no GPU. The classify route is the deterministic scanners
  alone; a deployment that wants a model-backed classifier adds it behind
  the same contract in a service of its own, which this process does not yet
  forward to. The audit route is model-backed only through
  `upstream_auditor`.
- The process holds no policy bundle. The cache keys carry a zero digest in
  the bundle's place; the caller and the pin already key the cache.
- The tainted admission pool is configured because the queue requires it and
  stays idle: an audit request does not carry the tree's taint, so the
  service cannot honestly place anything in it. Hold-mode requests take the
  high-impact pool and inline requests the other.
- Nothing is redeemed. The service dispatches nothing and holds no request
  bytes on its tickets; a pending ticket is the caller's to mint and redeem.
- There is no health route and no metrics endpoint. Alert on the log.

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
