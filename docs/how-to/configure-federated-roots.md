# Open a user tree from an OIDC access token

Use this profile on one evaluation instance of the [Token Service](run-the-token-service.md).
It covers the expiry signal in [ADR 0024](../adr/0024-session-check-and-expiry-rule.md).
Live directory integration, event delivery and the introspection sweep still need
separate verification. Keep the service off production traffic.

## Select the mode in the signed entry catalog

Without `federation`, the existing edge root endpoint remains available and
`POST /v1/token/root/federated` refuses requests. A nonempty `federation` array
**disables all ordinary root mints**, including scheduled roots. Use a dedicated
catalog for this mode. The process derives its provider list from that catalog
alone. Version it and sign the complete file with the required Registry
reviewers. See [the catalog API](../../crates/tatarus-token-service/src/entry_file.rs).

The following member belongs in the catalog payload. Replace the coordinate
placeholders with the issuer's public P-256 coordinates from a trusted source.
Keep private key material out of the catalog.

```json
{
  "federation": [
    {
      "name": "finance-idp",
      "provider": "keycloak",
      "edge": "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/gateway-edge",
      "entry_agent": "planner-agent",
      "issuer": "https://idp.example/realms/finance",
      "audience": "https://edge.example/finance",
      "client_id": "edge-web",
      "keys": {
        "current": {"kty": "EC", "crv": "P-256", "x": "<x>", "y": "<y>"}
      }
    }
  ]
}
```

Each route pins a registered edge and an agent. The agent's namespace determines
the tenant. Configure at most 16 distinct issuers, one route per tenant and
provider, and one to eight distinct keys per issuer. The key map uses exact
`kid` values. Each value has only the public members shown above for ES256,
or `kty` set to `RSA` with `n` and `e` for RS256. The name and client ID are
lowercase DNS labels. Both URLs must use canonical HTTPS spelling.

| Provider | Additional verified claims |
|---|---|
| `keycloak` | User flow, `azp` equal to the pinned client and `scope` containing the requested scopes |
| `entra` | Issuer `https://login.microsoftonline.com/<directory-guid>/v2.0`, matching `tid`, user flow, matching `azp` and delegated `scp` |
| `okta` | User `uid`, matching `cid` and `scp` array |

The issuer must supply the [ADR 0025](../adr/0025-edge-resource-server.md)
access-token profile including `client_id`, a single exact audience, `jti`,
`iat` and `exp`. A user session ID (`sid`) is required. This profile accepts
`at+jwt` and `application/at+jwt`, enforces zero clock leeway and limits the
credential lifetime to one hour. The endpoint cannot carry a DPoP proof and
refuses sender-bound credentials. The edge must still enforce its own route and
session controls. Confirm these settings with the issuer before enabling a
route. Provider defaults may differ.

## Run and verify

1. Run `tatarus-tokend check-config --config /etc/tatarus/tokend.json` against
   the new signed file. Missing entries, ambiguous bindings and invalid pins
   must fail before the catalog version advances.
2. Start the single service instance. From the registered edge use
   `POST /v1/token/root/federated` over mutual TLS with
   [FederatedRootBody](../../crates/tatarus-token-api/src/wire.rs), flow
   `three_legged` and the reviewed client, tenant, provider and entry agent.
   The service supplies the session policy name. Any supplied `session_issuer`
   must match it. Scopes must be present on the verified credential and in the
   signed agent grant. Each tree ends no later than credential expiry.
3. Confirm a successful request produces one WAL mint record. Check that
   a different tenant, an unapproved client, a repeated credential and
   `POST /v1/token/root` each produce a refusal without another mint record.
   Monitor the refusal reason and trace ID. Never log the credential.

A credential can be consumed before a later check or WAL write fails. Retry
with a fresh credential. The provider's replay guard is process-local. To
rotate keys or roll back, drain the edge, let all previously accepted credentials
expire, sign the reviewed policy under a higher catalog version and restart.
A crash loses the replay guard. Keep traffic stopped until potentially replayable
credentials have expired. Never run concurrent replicas with independent guards.

Run the local issuer-profile and refusal tests with
`cargo test --locked -p tatarus-tokend --test oidc --test config_verify`. The
tests use generated keys and a loopback mTLS listener. They do not qualify live
provider tenants, hardware custody or multi-replica operation.
