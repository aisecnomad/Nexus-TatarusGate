# How to fetch third-party credentials from HashiCorp Vault or OpenBao

A tool call to a backend that needs a third-party credential gets one from
the vault broker, at the egress boundary, and the agent never sees it
(`PRIN-133`, `ARCH-071`). The broker asks an external vault through the port
`tatarus_vault::ExternalVaultPort`.

`tatarus-vault-hashicorp` implements that port over the HTTP API of a
HashiCorp Vault or OpenBao server (`RMP-058`). This page shows what the
adapter sends, what Vault must have for it, how to configure and start the
adapter, and what each failure does to a call.

It is evaluation grade. `tatarus-extproc-server` starts this adapter and the
broker from the `vault` section of the file that `--security-adapters` names,
for read calls to the backends that section lists. It refuses a write call to
one of those backends. The backend bindings come from that private file and
not from signed configuration, and there is no live Vault or OpenBao
deployment rig ([VH1](../kernel/known-limits.md#tatarus-vault-hashicorp)).
Started with `--evaluation-adapters` instead, it starts no broker
([OA1](../kernel/known-limits.md#tatarus-advisor-opa)). The Rust under
[Configure and start the adapter](#configure-and-start-the-adapter) is for a
service you build yourself from the crates. Read `VH1` to `VH17` first.

## What the adapter sends

To log in, once and then again before the token runs out:

```text
POST /v1/auth/<mount>/login
Content-Type: application/json

{"name":"<role>"}
```

Vault's certificate auth method reads the client certificate of the TLS
connection, which is the workload's SVID: the configuration holds no Vault
token, role ID or secret ID. The token in the reply (`auth.client_token`)
stays inside the adapter and goes only to the configured Vault, in
`X-Vault-Token`.

Logins run beside the reads, and may take two seconds. A read that needs a
token waits for the login only until its own deadline, and the login goes
on: the read after it uses the new token. The token is replaced two thirds
of the way through its life, without holding up the reads.

With each new token, before the first read of a path, the adapter asks what
is mounted there:

```text
GET /v1/sys/internal/ui/mounts/<vault path>
X-Vault-Token: <token>
```

Vault and OpenBao answer this for any path under a mount that the token's
policy allows something on, with the type of the engine in `data.type`. If
it is not the `engine` the configuration names for the path, nothing is
read from it ([VH7](../kernel/known-limits.md#tatarus-vault-hashicorp)).

For each credential:

```text
GET /v1/<vault path>
X-Vault-Token: <token>
```

The path is the one the configuration names for the reference the route
gave. A reference that is not in the configuration is not asked about.

A reply is a credential only if it has a lease:

```json
{
  "lease_id": "database/creds/billing/2f6a...",
  "lease_duration": 240,
  "data": { "password": "...", "username": "..." },
  "wrap_info": null,
  "auth": null
}
```

The credential is the string at `data.<field>`, and it expires at the time
the read was asked plus `lease_duration`, or plus what is left of the
token's life if that is shorter: Vault revokes the leases a token read when
the token ends. A reply with an empty `lease_id` or a `lease_duration` of
`0` is a value Vault stores, which does not expire, and is refused
(`ARCH-177`): that is every read of the key value engine, including a
version 1 secret with a `ttl`, whose `lease_duration` is only a cache hint.
A key value mount with `leased_passthrough` does answer with a lease, of a
value that outlives it: the question about the mount is what keeps it out,
and Vault, unlike OpenBao, also names the engine of each reply in
`mount_type`. A reply that carries a Vault token (`auth`) or a wrapping
token (`wrap_info`) is refused too.

The broker then checks the credential again and refuses one that lives
longer than its ceiling: five minutes unless it was configured lower,
fifteen at most. On a tool route it also clamps the expiry to that of the
proof that authorised the release. On a model route the credential keeps the
expiry the adapter gave it.

## What Vault must have

### A listener that proves a SPIFFE ID

The adapter connects through the mutual TLS client of `tatarus-net`, which
accepts a server by the SPIFFE ID in its certificate, from the trust bundle,
and not by a DNS name ([VH2](../kernel/known-limits.md#tatarus-vault-hashicorp)).
Give Vault a listener with a certificate from your trust domain, for example
an X.509 SVID from SPIRE, and with the trust bundle as the client authority,
so that the gateway's SVID is accepted as a client certificate:

```hcl
listener "tcp" {
  address            = "10.0.4.12:8300"
  tls_cert_file      = "/etc/vault/svid.pem"
  tls_key_file       = "/etc/vault/svid.key"
  tls_client_ca_file = "/etc/vault/bundle.pem"
}
```

A Vault that already serves other clients with a web PKI certificate can
have this as a second listener. Replace the files and send Vault `SIGHUP`
when the SVID rotates.

### A role for the gateway, and nobody else

```shell
vault auth enable cert
vault write auth/cert/certs/tatarus-gateway \
    certificate=@bundle.pem \
    allowed_uri_sans=spiffe://prod.example/ns/tatarus-system/sa/gateway \
    token_policies=tatarus-egress \
    token_ttl=5m token_max_ttl=5m token_num_uses=0
```

`allowed_uri_sans` is what keeps any other workload of the trust domain from
logging in as the gateway. The adapter cannot see the role: check it
([VH3](../kernel/known-limits.md#tatarus-vault-hashicorp)). The role holds a
copy of the trust bundle; update it when the bundle rotates, or every login
is refused and no brokered call gets a credential. A token limited to a
number of uses is refused at login.

To take the gateway's access away, change the role and also revoke the
tokens it holds: Vault does not end them, and the adapter reads with the
token in hand until its replacement is refused, two thirds of the way
through its life, or until the last tenth of its life if replacements fail
as outages in between
([VH13](../kernel/known-limits.md#tatarus-vault-hashicorp)). A change to the
policy itself takes effect at once: Vault reads it at each request.

```shell
vault lease revoke -sync -prefix auth/cert
```

### A policy that reads the configured paths and revokes its own undelivered leases

```hcl
path "database/creds/billing" { capabilities = ["read"] }
path "sys/leases/revoke"      { capabilities = ["update"] }
```

The `sys/leases/revoke` capability lets the adapter call `PUT /v1/sys/leases/revoke`
(`{"lease_id":"...","sync":true}`) when a lease was issued by Vault but could not
be delivered to the caller (for example because the caller's deadline expired or
the request was cancelled). Without this rule, Vault returns `403` on cleanup and
an undelivered credential stays live until its TTL. Vault restricts
`sys/leases/revoke` to leases owned by the calling token (do not grant
`sys/leases/revoke-prefix` or `sys/leases/revoke-force`).

### Secrets that Vault leases, for less than the broker's ceiling

Use a secrets engine that issues a credential per read and ends it when the
lease ends: the database engine, or the cloud engines that create users or
keys. Set the role's TTL below the broker's ceiling, with a few seconds to
spare, because the expiry is counted from when the read was asked. A token
that lives less than the role's TTL shortens the credentials it reads, as
Vault ends them with it:

```shell
vault secrets enable database
vault write database/roles/billing db_name=billing \
    creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';" \
    default_ttl=4m max_ttl=4m
```

Each release reads a new lease. A tool route that makes a hundred calls a
minute keeps about four hundred live credentials under a four-minute TTL
([VH5](../kernel/known-limits.md#tatarus-vault-hashicorp)).

## Configure and start the adapter

```rust
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{SpiffeId, SystemClock};
use tatarus_net::{Address, Client, Destination, ExpectedServer};
use tatarus_vault::CredentialKind;
use tatarus_vault_hashicorp::{CertLogin, HashiCorpConfig, HashiCorpVault, SecretSpec};

let config = HashiCorpConfig {
    server: Destination {
        address: Address::from("10.0.4.12:8300".parse::<std::net::SocketAddr>()?),
        expected: ExpectedServer::Exact(SpiffeId::parse(
            "spiffe://prod.example/ns/vault/sa/vault",
        )?),
    },
    login: CertLogin::cert("tatarus-gateway"),
    secrets: vec![SecretSpec {
        tenant_id: "acme".to_owned(),
        // What a route names: the path of its `VaultSecretRef`.
        reference: "billing/api-key".to_owned(),
        // Where Vault serves it, and the type of engine mounted there.
        vault_path: "database/creds/billing".to_owned(),
        engine: "database".to_owned(),
        field: "password".to_owned(),
        header_name: "x-api-key".to_owned(),
        header_prefix: String::new(),
        kind: CredentialKind::ShortLivedApiKey,
    }],
};
let mut vault = HashiCorpVault::start(config, Client::new(identity), Arc::new(SystemClock))?;
vault.probe(Duration::from_secs(5))?;
```

`start` refuses a configuration before anything is read:

- a Vault path that is not names of letters, digits, `-`, `_` and `.`
  joined by `/`, or that has a segment `sys`, `auth`, `identity` or
  `cubbyhole` in any case and in any place (a namespace goes in front of a
  path, and `auth/token/lookup-self` answers with the caller's own token);
- a field with any other character;
- an engine type that is not such a name, or that is the key value engine
  (`kv`, `kv-v1`, `kv-v2`, `generic`) or `cubbyhole`, in any case: what
  they hold is stored, not issued;
- a header, a prefix or a kind the broker would refuse every time
  (`host`, `x-tatarus-*`, a prefix with a space, a refresh token, a static
  secret);
- two secrets with the same tenant and reference;
- one Vault path for two tenants: what Vault issues there would be released
  to both (two references of one tenant may name the same path). Paths are
  compared as written, so two paths that reach one role, such as
  `aws/creds/<role>` and `aws/sts/<role>`, are not caught: give each tenant
  roles of its own
  ([VH15](../kernel/known-limits.md#tatarus-vault-hashicorp));
- a mount or role that is not such a name;
- an empty set of SPIFFE IDs for Vault's listener.

Call `probe` when the service starts. A connection, a TLS handshake and a
login can take longer than the 250 ms a read may, and the first read logs in
if no probe did. Then hand the adapter to `VaultBroker::release_for_egress`
as the port.

## What each failure does to a call

The broker turns every failure into `503` with `Retry-After` for a tool
route (`DEP-121`). For a model route it may serve its one 60-second lease
for `Unavailable` and `Timeout` only (`DEP-122`); the other errors drop it.

| What happened | Error |
| --- | --- |
| A reference that is not configured, or not a HashiCorp Vault one | `SecretNotFound`, and Vault is not asked |
| `404`; another `4xx` except `403`, `412` and `429` | `SecretNotFound` |
| A `403` that no new token is answered otherwise for: `403` again after one new login, a `403` within ten seconds of one on the same path that caused a login, a new login that has not ended by the time the read is answered, or a read with the new token that ends in an outage or a timeout | `SecretNotFound` |
| A login Vault refused (a `4xx` except `412` and `429`, or a reply that is not a usable token), and after one, until a login succeeds, a read with no usable token, whatever a later login met: a refusal, an outage, or no end by the time the read is answered | `SecretNotFound` |
| A reply without a lease, from another type of engine, or with a Vault or wrapping token in it; a mount of another type | `NonCompliantCredential(ForbiddenCredentialKind)` |
| A credential whose life has ended by the time it is handed over | `NonCompliantCredential(AlreadyExpired)` |
| Any other `200` that is not a leased string in `data`, another `2xx`, more than 64 KiB, bytes that are not HTTP | `NonCompliantCredential(InvalidSecretValue)` |
| `3xx`, `412`, `429`, `5xx` (a sealed Vault answers `503`), no connection, a server that is not the configured one, a login that could not be made while no refusal stands | `Unavailable` |
| No answer inside the caller's deadline or 250 ms, whichever is shorter, except as above | `Timeout` |

A login Vault refused is not an outage: Vault no longer admits the gateway,
so the token in hand is no longer used, and every read is `SecretNotFound`,
which ends a model route's lease, until a login succeeds. The refusal stands
for every reference, whether a read or the token's replacement met it, and
an outage after it does not undo it: a Vault that is sealed or cannot be
reached once it has refused the gateway does not bring a lease back. A
replacement that could not be made, with no refusal standing, leaves the
token in hand in use until the last tenth of its life, and is tried again
five seconds later. `probe` returns `Unavailable` for both.

Vault answers `403` both for a token it revoked or forgot and for a path the
policy does not allow. One new login tells them apart, and the token in hand
is kept until a new one comes; after that a `403` on that path is read as
the policy's answer for ten seconds. A login that failed, or took more than
its two seconds, is not tried again by a read for one second.

A read whose deadline passes while it waits for a login fails with `Timeout`
and leaves the login running: the next read uses the token the login
brings. Not while a refusal stands. A read that Vault refused with `403`,
and a read while a refused login stands, are answered `SecretNotFound` 50 ms
before their deadline if the login has not ended by then, and so is a read
with the new token that ends in an outage or a timeout. A path whose last
answer from Vault was a refusal is `SecretNotFound` through an outage too,
for every reference that names it, until a read of it succeeds; and a login
Vault refuses while a read waits on it ends that read as `SecretNotFound` at
once. Access that Vault withdrew is therefore not served from a model route's
lease while a slow login goes on or Vault is down, except on a host too
loaded to hand the answer over in those 50 ms
([VH14](../kernel/known-limits.md#tatarus-vault-hashicorp),
[VH16](../kernel/known-limits.md#tatarus-vault-hashicorp)).

## Run the tests against your Vault or OpenBao

The ordinary tests use a scripted Vault. The [Linux FIPS candidate](release-2-capability-pack.md)
uses OpenBao 2.7.3 and an isolated PostgreSQL cluster per database case.
Use a disposable database for local runs as well. The tests in
`tests/live_vault.rs` start a real development server for each test, with a
listener like the one above, and configure it as root:

```shell
TATARUS_VAULT_BIN=/path/to/vault \
TATARUS_VAULT_POSTGRES_URL='postgresql://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable' \
  cargo test -p tatarus-vault-hashicorp --test live_vault -- --ignored --test-threads=1
```

`TATARUS_VAULT_POSTGRES_URL` and `psql` are needed by the two tests of a
database credential, which check that the released password logs in to
PostgreSQL, that it stops working when Vault ends the lease, and that it
ends with the token that read it, and by the broker conformance suite. The
others need only Vault. The URL is handed to Vault on standard input, and to
`psql` in its environment, so that it is on no command line.

`live_the_broker_conformance_suite_passes` runs the suite every adapter of
the broker runs (`tatarus_vault::conformance`, `IDN-113`) against the real
server: a database credential as the short-lived secret, whose released
password must log in to PostgreSQL; the value of a key value mount with
`leased_passthrough` as the long-lived one; a database path with no role as
the missing one; a second database role that the gateway's policy then stops
allowing, for a withdrawal; the server's process paused with `SIGSTOP`, for
a vault that does not answer; and `operator seal` to stop it. A third
database role is a second tenant's secret: the suite reads it for that
tenant, under the same reference as the billing credential, and checks that
the password released for each tenant logs in as that tenant's role; it asks
for the reference under a tenant with nothing configured, under each
tenant's ID in another case and under another kind of vault, and for the
reports reference under the second tenant, none of which may be found. The same suite runs in CI against the in-memory vault and against
this adapter with a scripted Vault, in the shapes of Vault and of OpenBao
(`tests/conformance.rs`). There a run whose only failures are timeouts is
made again, up to three times, because a busy machine can miss 250 ms: in
CI the deadline is the best of three runs.

For OpenBao, set `TATARUS_VAULT_BIN` to the `bao` binary. Its command line
reads `VAULT_ADDR` and `VAULT_TOKEN` when `BAO_ADDR` and `BAO_TOKEN` are not
set, which is how the tests address both servers. The same tests passed
against Vault 1.18.5 and OpenBao 2.7.3
([VH12](../kernel/known-limits.md#tatarus-vault-hashicorp)).

A revocation is queued unless it is asked for with `-sync`: `lease revoke`
returns before the credential stops working. The tests revoke with `-sync`,
and so should you in an incident
([VH6](../kernel/known-limits.md#tatarus-vault-hashicorp)).
