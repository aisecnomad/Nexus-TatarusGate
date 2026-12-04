# Gap 2: Consistent Denial Mapping

## Problem

The proxy must preserve the Engine's refusal reason and distinguish an
unavailable dependency from a completed refusal. Each failure stops
forwarding. Without this, a 503 (retriable) can be returned where a 403
(terminal denial) is correct, or vice versa.

## Security invariant

The HTTP response to the caller is an exact mapping of the typed outcome.
No outcome forwards the call. No outcome is ambiguous between retriable
and terminal.

## Mapping table

| Condition | HTTP | Body | Retry |
|---|---|---|---|
| Missing, invalid or revoked access token | 401 + Bearer challenge pointing to protected resource metadata | - | With a valid token |
| Policy or inspection refusal | 403 | Fixed reason + trace ID | No |
| Dependency unavailable or late, or required freshness expired | 503 + `Retry-After` | Trace ID | Yes |
| State-changing request sent and outcome unknown | 504 | `outcome_unknown` + operation ID. No `Retry-After`. Do not automatically resubmit | No (outcome must be resolved first) |

## Patch location (estimated)

- The HTTP boundary handler (MCP, A2A, or HTTP proxy path) — where the
  typed `Verdict` or `EngineAnswer` is converted to an HTTP response
- The JSON-RPC error mapping (MCP path) — application error codes
- Possibly the gRPC ext_proc response path

## Implementation sketch

```rust
fn verdict_to_response(verdict: &Verdict) -> Response {
    match verdict {
        Verdict::Forward(_) => unreachable!("forward is handled above"),
        Verdict::Refuse(refused) => match refused.reason() {
            Reason::InvalidToken | Reason::RevokedToken => {
                Response::builder()
                    .status(401)
                    .header("WWW-Authenticate", bearer_challenge())
                    .body(json!({ "trace_id": refused.trace_id() }))
            }
            Reason::PolicyDenied | Reason::ResponseWithheld | .. => {
                Response::builder()
                    .status(403)
                    .body(json!({
                        "reason": refused.reason().as_str(),
                        "trace_id": refused.trace_id(),
                    }))
            }
            Reason::DependencyUnavailable | Reason::StaleFreshness | .. => {
                Response::builder()
                    .status(503)
                    .header("Retry-After", "5")
                    .body(json!({ "trace_id": refused.trace_id() }))
            }
            Reason::OutcomeUnknown => {
                Response::builder()
                    .status(504)
                    .body(json!({
                        "outcome": "unknown",
                        "operation_id": refused.operation_id(),
                        "trace_id": refused.trace_id(),
                    }))
                // No Retry-After. The caller must resolve the outcome.
            }
        },
        Verdict::Pause(paused) => {
            // Approval required — 403 with the ticket
            Response::builder()
                .status(403)
                .body(json!({
                    "reason": "approval_required",
                    "ticket": paused.ticket(),
                    "trace_id": paused.trace_id(),
                }))
        }
    }
}
```

## Test vectors

1. Each Reason variant maps to its designated status code
2. A 503 carries Retry-After; a 504 does not
3. A 401 carries a Bearer challenge
4. No variant produces a 2xx or forwards

## Files touched

2–3 files, within the 20-file budget.
