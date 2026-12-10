# Stock Envoy in front of `tatarus-gateway`

`tatarus-gateway` is the gRPC server an unmodified Envoy 1.40.2 calls through
its `ext_authz` and `ext_proc` filters (ADR 0018, ADR 0027). This directory
holds one governed MCP route:

| File | What it is |
| --- | --- |
| `envoy.yaml` | Envoy 1.40.2: a mutual-TLS listener, `ext_authz` (gates 1 to 3), Envoy's own header strip, `ext_proc` with both bodies `BUFFERED` (gates 1 to 8), the router. Both filters fail closed with 503. One route, `/mcp`, names `tatarus_route: payments-mcp`; every other path is refused by `ext_authz`. |
| `gateway.json` | The gateway's configuration. `envoy.runtime` declares the Envoy configuration above in `tatarus-envoy`'s model; the gateway audits it at start-up and derives the `ext_proc` stream settings it enforces from it. The paths, the digests and the egress thumbprint are placeholders to fill in. |

## What is checked, and how

```sh
# envoy.yaml passes audit_envoy_config, gateway.json declares exactly what
# envoy.yaml does, and the configuration file rejects unknown members.
cargo test -p tatarus-gateway --test example

# Envoy itself accepts the file (paths pointed at real certificate files).
envoy --mode validate -c envoy.yaml

# Stock Envoy 1.40.2 in front of the gateway, on loopback: an allowed
# tools/call reaches the backend with the exact bytes the gateway bound and
# only the exchanged credential; a policy denial is a 403 with the JSON-RPC
# refusal (-31080); no token is a 401 with a challenge; a path with no
# governed route is a 403 from ext_authz; the gateway down is a 503. Nothing
# refused reaches the backend. The test points envoy.yaml at its own
# certificates and ports; the gateway's ports are scripted (see below).
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --output envoy-1.40.2 \
  https://github.com/envoyproxy/envoy/releases/download/v1.40.2/envoy-1.40.2-linux-x86_64
printf '%s  %s\n' 1d64506e25c1844f146162ddb2ece7010fa4e784faddb40a079021491f1f03cc envoy-1.40.2 \
  | sha256sum --check --strict
chmod +x envoy-1.40.2
TATARUS_ENVOY="$PWD/envoy-1.40.2" \
  cargo test -p tatarus-gateway --test envoy -- --ignored --nocapture
```

The `Stock Envoy wire rehearsal` workflow
(`.github/workflows/envoy-wire-baseline.yml`, job `gateway`) runs the last
command against the same pinned binary.

## Running the binary

```sh
cargo build --release -p tatarus-gateway
target/release/tatarus-gateway examples/gateway/gateway.json
envoy -c examples/gateway/envoy.yaml
```

The binary reads the configuration, verifies everything it names in a fixed
order, and only then binds the listener. On the first failure it prints one
line naming the part (never a path or a value) and exits with status 1:

| Message | Cause |
| --- | --- |
| `usage: tatarus-gateway <config.json>` | wrong arguments |
| `the configuration file could not be read or is not valid` | unreadable, not JSON, an unknown member |
| `a configuration value is not valid` | a SPIFFE ID, digest, URI, tier or limit; the decision deadline not below Envoy's `message_timeout`; Envoy outside the trust domains |
| `the declared Envoy configuration is not conformant` | `envoy.runtime` fails `audit_envoy_config` or `audit_stream_settings` |
| `the pinned trust roots could not be loaded` | the file does not match `trust_roots.sha256` |
| `the gateway TLS identity could not be loaded` | the SVID, key or bundle; or the gateway cannot complete mutual TLS with itself |
| `the policy bundle did not verify` | signatures (two policy signers in the trust roots), rollback guard, floor monotonicity |
| `the registry did not verify` | signatures (two Registry reviewers), rollback guard, a tool input schema that does not compile |
| `the dispatch-intent WAL could not be opened` | the WAL directory, the audit key, or its node chain |
| `the dispatch-intent WAL key is not attested hardware custody` | the node chain carries no `custody_attestation`, or one that does not verify, and the Registry has high-impact tools |
| `the revocation authority settings are not valid` | the authority's entry or freshness key |
| `the token service could not be started` | the key store or the signed entry catalog |
| `the listen address could not be bound` | the listener |

`SIGTERM` or `SIGINT` stops accepting connections, lets open calls finish
within `limits.drain_timeout_ms`, stops the revocation feed, and exits 0.

The files the configuration names come from the platform's own tools: the
trust roots and the node audit chain from enrolment (`wal.node_chain` must be
the enrolment output as written, with its `custody_attestation`), the policy
bundle from `tatarus-pap` (`tatarusctl policy`), the Registry from two
reviewers (`tatarus_registry::sign_registry`), the entry catalog from
`tatarus_token_service::sign_minimal_entry_catalog`, the revocation keys from
`tatarusctl init-key`, and the X.509-SVIDs from SPIRE. No single command in
this repository produces the whole set yet.

## What the binary cannot do yet

**It denies every call that would be allowed.** Gate 7 asks the in-process
Token Service for the exchanged credential with `ExchangeCaller::Gateway`,
which names the calling workload by a `tatarus_net::PeerIdentity`. Only a TLS
handshake that `tatarus-net` performs can make one, and the caller's
handshake was Envoy's: the gateway sees the caller's certificate only as
Envoy forwards it (`source.certificate`). The binary therefore wires
`NoActorIdentities`, and the exchange fails closed (503). Denials, the 401
challenge, revocation and the WAL work end to end; the allowed path is
proven against stock Envoy with scripted ports (`tests/envoy.rs`) and with
the real revocation replica and WAL behind the gateway (`tests/adapters.rs`).
The missing piece is named in `docs/kernel/known-limits.md` (`GW-1`).
