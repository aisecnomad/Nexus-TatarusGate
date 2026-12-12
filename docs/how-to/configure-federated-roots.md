# Open a user or service tree from an OIDC access token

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

## Bind a service account instead of a user

Omitting `workload` keeps the existing user-only route. Add the following
member **inside a binding** to permit only a two-legged service account.
Use the provider subject, the registered entry agent’s exact SPIFFE ID and
the opaque handle of its accountable human owner. Registry reviewers must
check this assignment against the provider directory and the ownership
record. The service checks the handle's format. Ownership grants no user
authority. An older reader rejects this member. Rust callers constructing
`Binding` directly use `workload: None` for a user route.

```json
{
  "workload": {
    "subject": "batch-principal",
    "spiffe_id": "spiffe://prod.tatarus.internal/ns/finance/sa/planner-agent",
    "owner": "usr_7c1f3a9e5b2d4f08"
  }
}
```

The following restrictions supplement the shared issuer, signature, access
token, client and audience checks. They describe the accepted fixture profile.
Confirm actual claim issuance and mapping before considering any deployment.

| Provider | Workload credential |
|---|---|
| Keycloak | Matching `azp`, an explicit client-credentials grant or matching service-account username, no user claims and scopes in `scope` |
| Entra | Also sign `workload.entra_object_id` with the service principal’s object GUID. Require matching `tid`, `oid` and `azp`, `idtyp=app`, permissions in `roles` and no delegated `scp` |
| Okta | Matching `sub`, `cid` and signed client ID, no `uid`, and scopes in the `scp` array |

Before upgrading, check the Entra directory GUID in each issuer URL and
the workload object GUID against the provider. Both must use lowercase
hexadecimal digits and the standard hyphen positions. Correct and re-sign
any affected catalog before rollout. Configuration validation rejects
mixed-case and uppercase GUIDs.

For both Keycloak flows, if the issuer supplies both `gty` and `grant_type`,
their values must agree.

Use `two_legged` on the federated endpoint. Omit both session fields. The
edge must verify the agent SVID and supply the attested pod UID and certificate
thumbprint. This endpoint trusts the registered edge for those two values.
No caller can select a different subject. The token and mint record use the
registered agent SPIFFE ID. The same service-subject revocation covers all
routes to this identity. Neither the provider subject nor the human owner
becomes the token's user. The same credential expiry and both scope
checks apply. Keep AWS and Google STS outside this profile.

## Run and verify

1. Run `tatarus-tokend check-config --config /etc/tatarus/tokend.json` against
   the new signed file. Missing entries, ambiguous bindings and invalid pins
   must fail before the catalog version advances.
2. Start the single service instance. From the registered edge use
   `POST /v1/token/root/federated` over mutual TLS with
   [FederatedRootBody](../../crates/tatarus-token-api/src/wire.rs), the signed
   route's flow and the reviewed client, tenant, provider and entry agent.
   For `three_legged`, the service supplies the session policy name. Any
   supplied `session_issuer` must match it. Scopes must be present on the verified credential and in the
   signed agent grant. Each tree ends no later than credential expiry.
3. Confirm a successful request produces one WAL mint record. Check that
   a different tenant, an unapproved client, a repeated credential and
   `POST /v1/token/root` each produce a refusal without another mint record.
   Monitor the refusal reason and trace ID. Never log the credential.

## Retain replay decisions across restarts

With signed routes and `replay.postgres`, the process also requires the
[federation migration](../../crates/tatarus-exchange-proof/sql/federation.sql).
Follow the [writer rollout](token-proof-replay.md) before starting it.
The process checks the additional function and writer grant before binding.
A proof-only catalog can still use the earlier proof migration alone.

The local adapter authenticates the provider and claims before the shared
check. A committed slot is keyed by a digest of the verified tenant, issuer
and token ID. It lasts through credential expiry even when the requested tree
is shorter. A new signature over the same ID cannot open a second tree.
After a database wait the mint path checks the current catalog, expiry,
session and revocations again. An interrupted commit or a later refusal
can leave the credential spent. Obtain a fresh credential for any retry.
An unavailable shared replay writer returns 503. A duplicate or a full
provider-local guard returns 401. The local guard runs before the shared
writer, so check both when investigating refusals. Neither failure
produces a new mint record. Use the trace ID to correlate logs.

Both `none` and `single_replica_memory` retain the provider's local guard
only for the life of the process. Never mix authorities. If the guard is lost,
drain the edge and wait out all potentially replayable provider credentials.
Keep one service instance because live trees, sessions and call budgets
remain local. To roll back, preserve the
writer and its watermark, drain outstanding credentials and sign the
previous bindings under a higher catalog version before restarting.

Run the local issuer-profile and refusal tests with
`cargo test --locked -p tatarus-tokend --test oidc --test config_verify`. The
tests use generated keys and a loopback mTLS listener. They do not qualify live
provider tenants, hardware custody or multi-replica operation.
