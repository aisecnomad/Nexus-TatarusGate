# Gap 3: Non-Terminal MCP Messages

## Problem

The response hook sees only terminal responses. Error payloads,
notifications, and server-to-client sampling/elicitation skip mediation.
An attacker controlling the MCP server can exfiltrate data or inject
instructions through these unmediated channels.

## Security invariant

Every message from the MCP server to the client passes through the
response mediation hook. Server-to-client requests (sampling, elicitation)
are treated as new authorization events.

## Patch location (estimated)

- `crates/agentgateway-mcp/src/handler.rs` — the message dispatch loop
  that currently filters for terminal responses only
- Possibly the stream handler that processes SSE or WebSocket frames

## Implementation sketch

```rust
// Current: only terminal responses are mediated
// match message {
//     Message::Response(resp) if resp.is_terminal() => mediate(resp),
//     _ => forward_unmediated(message),
// }

// Patched: every server-to-client message is mediated
match message {
    // Terminal response — existing mediation path
    Message::Response(resp) => mediate_response(resp),

    // Error payload — deny or pass based on policy
    Message::Error(err) => mediate_error(err),

    // Notification — inspect for data exfiltration
    Message::Notification(notif) => mediate_notification(notif),

    // Server-to-client request (sampling, elicitation) —
    // treat as a new authorization event
    Message::Request(req) if req.is_server_initiated() => {
        authorize_server_request(req)
    }
}
```

### Server-to-client requests

Sampling and elicitation are the highest-risk non-terminal messages: the
server asks the client's model to process content. These must be authorized
as new calls, not passed through as part of the existing call's response.

```rust
fn authorize_server_request(req: ServerRequest) -> Result<(), Error> {
    // Build a new Call for this server-initiated request
    let call = Call {
        trace_id: current_trace_id(),
        route: current_route(),
        caller: Some(Caller::Workload { id: server_spiffe_id }),
        token: None, // Server-initiated, no delegation token
        target: Target {
            kind: TargetKind::Agent, // Sampling is agentic
            classes: ActionClasses::most_dangerous(),
            effect: Effect::ReadOnly,
        },
    };
    // Run through gates 1-3
    // ...
}
```

## Test vectors

1. Terminal response — mediated (existing behavior)
2. Error payload — mediated, taint checked
3. Notification with sensitive data — denied
4. Sampling request — authorized as new call
5. Elicitation request — authorized as new call

## Files touched

1–2 files, within the 20-file budget.
