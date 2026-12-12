# Linux framework daemon transport

The server accepts the [cooperative framework protocol](../../docs/how-to/framework-middleware.md)
on an administrator-provisioned Linux Unix socket. It verifies the peer UID and
GID before reading bytes. The configured `Authority` resolves the caller's
gateway-issued delegation tree, rechecks live policy and revocation on every
operation, and commits cooperative audit evidence. An implementation may share
TatarusGate's Engine, Registry and taint state. This crate supplies the transport
and session state, and requires those authority bindings at deployment.

Provision one daemon account and one account per local trust boundary. Give
only the approved client accounts access to its socket. The socket directory and
daemon configuration belong to the administrator. Keep key material and gateway
credentials outside the agent process. An expired registration must be opened
again through the authoritative gateway.

A request uses one bounded frame and one absolute deadline, including the live
authority call. The server allows one input check and one matching output check
per invocation. It rejects a substituted route name or kind, duplicate calls, a
check from a different peer and any output without an allowed input. On
saturation, parse failure or timeout the server closes the stream. The client
blocks tool execution or withholds the result. A stopped daemon invalidates
its registrations. Restart recovery never replays a call.

```sh
cargo test --locked -p tatarus-middleware
cargo clippy --locked -p tatarus-middleware --all-targets -- -D warnings
```

The socket-pair tests use kernel credentials and the normal frame parser.
Deployed qualification needs the actual administrator-provisioned listener,
gateway authority bindings, and independent collection of middleware receipts.
