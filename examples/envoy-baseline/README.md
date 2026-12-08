# Stock Envoy wire rehearsal

This fixture runs the unmodified Envoy v1.40.2 Linux x86-64 release at
`b2d89e0ae53916f28770771fbdd49c5c99c5c5a2`. It accepts only the executable
with SHA-256 `1d64506e25c1844f146162ddb2ece7010fa4e784faddb40a079021491f1f03cc`.
The workflow uses Go 1.26.11 and verifies the checked-in module sums.

```bash
cd examples/envoy-baseline
go mod verify
GOTOOLCHAIN=local go run -buildvcs=false -mod=readonly . /absolute/path/to/envoy-1.40.2-linux-x86_64
```

The harness listens on loopback and creates short-lived TLS 1.3 credentials in
a private directory. Envoy's external authorizer checks the authenticated peer
certificate and authorizes the fixture route. Envoy strips the caller's
authorization header and sends the authorization metadata and exact 2,048-byte
buffered body to the external processor. The backend accepts the request only
when it sees one synthetic exchanged credential and the original body.

The report records four observations from the pinned binary.

| Case | HTTP status | Backend requests |
| --- | ---: | ---: |
| Authorized request with synthetic exchange | 204 | 1 |
| Authorization refusal | 403 | 0 |
| Simulated token-exchange outage | 503 with `Retry-After: 1` | 0 |
| External processor transport outage | 500 | 0 |

The fixture rehearses the request path only. `envoy.yaml.tmpl` is not a
governed-route configuration: its external processor never sees the response,
so gate 8 does not run, and `tatarus_envoy::audit_envoy_config` refuses it. The
template's header comment lists what a governed route needs instead.

The `Stock Envoy wire rehearsal` workflow retains only the JSON report.
RMP-054 still requires this flow with the production Token Service and a gate 7
trace. RMP-056 requires replaying the same recorded traffic through both deployed
data planes and comparing every decision.
