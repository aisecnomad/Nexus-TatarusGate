# Stock Envoy in front of `tatarus-gateway`

`tatarus-gateway` is the gRPC server an unmodified Envoy 1.40.2 calls through
its `ext_authz` and `ext_proc` filters (ADR 0018, ADR 0027). This directory
holds one governed MCP route:

| File | What it is |
| --- | --- |
| `envoy.yaml` | Envoy 1.40.2: a mutual-TLS listener, `ext_authz` (gates 1 to 3), Envoy's own header strip, `ext_proc` with both bodies `BUFFERED` (gates 1 to 8), the router. Both filters fail closed with 503. One route, `/mcp`, names `tatarus_route: payments-mcp`; every other path is refused by `ext_authz`. The caller's client certificate reaches `ext_authz` twice: the leaf in `source.certificate` (`include_peer_certificate`) and the chain the caller presented in `x-forwarded-client-cert`, which the connection manager writes itself (`forward_client_cert_details: SANITIZE_SET`, `set_current_client_cert_details: { chain: true }`) in place of any value the caller sent. |
| `gateway.json` | The gateway's configuration. `envoy.runtime` declares the Envoy configuration above in `tatarus-envoy`'s model; the gateway audits it at start-up and derives the `ext_proc` stream settings it enforces from it. `envoy.forward_client_cert_details` declares what `envoy.yaml` does with `x-forwarded-client-cert` (`sanitize_set`, or `sanitize`, in which case the gateway reads the leaf alone and refuses a check that carries the header); no other mode is accepted. The paths, the digests and the egress thumbprint are placeholders to fill in. |

## What is checked, and how

```sh
# envoy.yaml passes audit_envoy_config, gateway.json declares exactly what
# envoy.yaml does, and the configuration file rejects unknown members.
cargo test -p tatarus-gateway --test example

# Envoy itself accepts the file (paths pointed at real certificate files).
envoy --mode validate -c envoy.yaml

# The allowed path through the in-process Token Service, on loopback with a
# client playing Envoy: the backend's credential is the Token Service's child
# token, bound to the gateway's certificate, for the caller's pod; a token
# bound to another certificate than the one forwarded, a caller certificate
# on the gateway's deny list, and forwarded details that do not name one
# caller are refused.
cargo test -p tatarus-gateway --test exchange

# Stock Envoy 1.40.2 in front of the gateway, on loopback, with the
# in-process Token Service behind gates 2 and 7: an allowed tools/call
# reaches the backend with the exact bytes the gateway bound and only the
# child token, bound to the certificate Envoy presented the backend; the
# gateway reads the chain the caller presented, leaf first, and an
# x-forwarded-client-cert the caller sets is replaced by Envoy; a policy
# denial is a 403 with the JSON-RPC refusal (-31080); no token, or a caller
# certificate on the gateway's deny list, is a 401; a path with no governed
# route is a 403 from ext_authz; the gateway down is a 503. Nothing refused
# reaches the backend. The test points envoy.yaml at its own certificates
# and ports; the catalog, revocation copy, Engine and WAL are scripted.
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
| `the gateway TLS identity could not be loaded` | the SVID, key or bundle; the gateway cannot complete mutual TLS with itself; its SVID names no pod instance; or `envoy.egress_certificate_sha256` is not the SHA-256 of its SVID |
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

## Caller identity and the exchanged credential

Envoy terminates the caller's mutual TLS. The gateway names the caller only
by the chain Envoy forwards, which it verifies itself on every `ext_authz`
check and again when `ext_proc` brings the body
(`tatarus_net::IdentitySource::verify_forwarded_peer`): against the anchors
of its own trust domain only, at the current time, against its certificate
deny list, and with a pod instance required. That one verified leaf is the
gate 1 caller (SPIFFE ID and pod), the certificate gate 2 holds the token's
`cnf` to, and the actor gate 7 asks the Token Service to exchange the token
for. When Envoy also names the caller (`source.principal`), it must be the
chain's SPIFFE ID.

The Token Service binds the credential it mints to the forwarder's
certificate, the gateway's own X.509-SVID, and the gateway releases a
credential only for the egress certificate it is configured with. So
Envoy's egress certificate (`egress.pem`, `egress-key.pem`) must be the
gateway's X.509-SVID, `envoy.egress_certificate_sha256` its SHA-256, and the
SVID must name a pod instance; start-up refuses anything else.

## What the binary cannot do yet

See `docs/kernel/known-limits.md` (`GW-1`, `GW-12`). In short:

- **Rotation.** The gateway's own identity, as the forwarder the Token
  Service binds credentials to, and the egress thumbprint are fixed at
  start-up. Once that SVID expires the Token Service refuses every exchange
  (503); once Envoy presents a renewed one, the credentials are bound to a
  certificate Envoy no longer presents. The gateway must be restarted with
  the renewed SVID and its thumbprint.
- **The certificate deny list is empty.** The gateway checks every forwarded
  chain against it, but nothing in the binary fills it; a caller is cut off
  by a revocation of its workload or pod instead.
- **The gateway vouches for the caller.** A forwarded chain proves the
  certificate, not that the caller holds its key: Envoy's handshake did. The
  Token Service accepts the gateway's word (`EndpointVouched`) only for a
  parent token with no earlier actor, outside high-assurance trees, and
  within the tree's 15-minute renewal window, and refuses the exchange
  otherwise (503). The gateway has no way yet to carry the caller's own
  proof (`ExchangeCaller::GatewayWithProof`).
