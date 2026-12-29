# How to check relationships in OpenFGA

Gate 5 asks two questions about a call that names a record: does the user
have the required relationship to the record, and is the record in the record
set of the task (`POL-129`). The relationship store that answers them is
OpenFGA, which TatarusGate calls and does not build (`ARCH-182`).

`tatarus-relationship-openfga` is the adapter between the Gate 5 port and the
HTTP API of an OpenFGA server (`RMP-057`). This page shows what your
authorization model must define, how to start OpenFGA for the adapter, how to
hand the adapter to Gate 5, and what each failure does to a call.

It is evaluation grade. `tatarus-extproc-server` starts this adapter and the
Gate 5 relationship gate from the `relationship` section of the file that
`--security-adapters` names. It asks the store about calls on the routes that
section lists. The route rules come from that private file and not from
signed configuration, and no live OpenFGA sidecar runs on the deployed rig
([RS1](../kernel/known-limits.md#tatarus-relationship-openfga)). Started with
`--evaluation-adapters` instead, it asks no store
([OA1](../kernel/known-limits.md#tatarus-advisor-opa)). The Rust under
[Hand the adapter to Gate 5](#hand-the-adapter-to-gate-5) is for a service
you build yourself from the crates. Read `RS1` to `RS11` first.

## The contract

For each check the adapter sends one request, which carries both questions:

```text
POST /stores/<store id>/batch-check
Content-Type: application/json

{"authorization_model_id":"<model id>",
 "checks":[
  {"correlation_id":"relationship",
   "tuple_key":{"object":"customer:cust_42","relation":"viewer","user":"user:usr_3f9a1c2b7d4e5f60"}},
  {"correlation_id":"task-scope",
   "tuple_key":{"object":"task:t-1","relation":"record","user":"customer:cust_42"}}],
 "consistency":"HIGHER_CONSISTENCY"}
```

| In the request | Where it comes from |
| --- | --- |
| `user` of the first check | The subject. A person is `user:<handle>`. A service is `service:<SPIFFE ID without the scheme>`, for example `service:prod.example/ns/finance/sa/refund-bot`. |
| `relation` of the first check | The relation the route requires. |
| `object` of the first check | The record the call names, `<type>:<id>`. |
| Second check | The record as the user of the relation `record` on the object `task:<task id>`. |
| `authorization_model_id` | The model the adapter is configured with. It never asks under "the latest model". |
| `consistency` | Always `HIGHER_CONSISTENCY`, so that OpenFGA does not answer from its own check cache. |

The type names `user`, `service` and `task` and the relation `record` are the
adapter's defaults (`Mapping::standard()`). A `Mapping` with other names fits
a model you already have.

The answer is used only if all of these hold:

- the status is `200`;
- the header `Openfga-Authorization-Model-Id` appears once and names the
  configured model;
- the body is `{"result":{"relationship":{"allowed":<boolean>},"task-scope":{"allowed":<boolean>}}}`
  and nothing more.

A missing boolean is never read as `true` or as `false`.

## What your model must define

- The record's type has the relation the route requires, and the types
  `user` and `service` (or the ones you map) may hold it.
- The type `task` has the relation `record`, and the record types may hold
  it.

`crates/tatarus-relationship-openfga/openfga/model.json` is an example with
one record type, `customer`. It is the model the tests against a real OpenFGA
write:

```json
{
  "schema_version": "1.1",
  "type_definitions": [
    { "type": "user" },
    { "type": "service" },
    {
      "type": "customer",
      "relations": { "viewer": { "this": {} } },
      "metadata": { "relations": { "viewer": {
        "directly_related_user_types": [{ "type": "user" }, { "type": "service" }] } } }
    },
    {
      "type": "task",
      "relations": { "record": { "this": {} } },
      "metadata": { "relations": { "record": {
        "directly_related_user_types": [{ "type": "customer" }] } } }
    }
  ]
}
```

Write it with `POST /stores/<store id>/authorization-models` and keep the
`authorization_model_id` of the answer: it is what you configure. When you
write a newer model, the adapter keeps asking under the old one until you
change its configuration.

If a route requires a relation the record's type does not define, or a call
names a record of a type the model does not have, OpenFGA reports the question
as invalid. The adapter does not read that as "no relationship": the call is
refused with `503`, so that a wrong model or a wrong route is not hidden as a
deny. OpenFGA also refuses a relation name longer than 50 characters, which
`Relation` allows, with the same result.

**A caller can cause that `503` on purpose**: the record comes from the call,
so naming a record of a type the model lacks (`order:o-1` where the model has
no `order`) is refused as an outage with `Retry-After`, every time. Alerts on
runs of relationship outages will fire on such a caller as well as on a store
that is down. Restrict the record types a route accepts before Gate 5 asks
([RS8](../kernel/known-limits.md#tatarus-relationship-openfga)).

The adapter reads only the id of the model, at `probe`, and checks it against
the one configured; it does not interpret the rules. A model that lets anyone
hold `record` on a task, or that grants a relation to every user, is answered
as it is written ([RS6](../kernel/known-limits.md#tatarus-relationship-openfga)).
`probe` reads at most 1 MiB of model, 64 levels deep and 200,000 values; a
larger model is refused at start.

## Start OpenFGA

Provision the PostgreSQL database and migrate its schema with the matching
OpenFGA release before starting the server. The live tests use the in-memory
datastore and do not verify this PostgreSQL deployment.

The adapter speaks mutual TLS and sends a request only to a server that
proves the SPIFFE ID you configure. OpenFGA can present a workload
certificate on its HTTP listener:

```bash
openfga run \
  --datastore-engine postgres --datastore-uri "$OPENFGA_DATASTORE_URI" \
  --http-addr 127.0.0.1:8443 \
  --http-tls-enabled --http-tls-cert /run/identity/svid.pem --http-tls-key /run/identity/key.pem \
  --grpc-addr 127.0.0.1:8081 \
  --metrics-enabled=false \
  --playground-enabled=false
```

OpenFGA serves the same API twice: on the HTTP listener and on a gRPC
listener, which its HTTP listener itself calls. The gRPC listener is
plaintext and unauthenticated, and by default it listens on `0.0.0.0:8081`;
the metrics listener, by default on `0.0.0.0:2112`, is open as well. Without
`--grpc-addr` on loopback, **anyone who reaches port 8081 can write tuples
and so decide both answers**, whatever is in front of the HTTP listener.
Check with `ss -ltn` that nothing of OpenFGA's listens beyond loopback.

The tests start it with the in-memory datastore, the gRPC listener on a
loopback port of its own and metrics off, and with OpenFGA's check caches
on, to show that a removed tuple is seen through them.

OpenFGA's TLS listener speaks HTTP/1.1 only (it negotiates no ALPN). Each
check that is abandoned at its deadline closes its connection, so the next
check pays for a new TCP connection and TLS handshake inside its 50 ms.

OpenFGA does not ask the client for a certificate, and the adapter sends no
token. **OpenFGA started like this does not know who is asking**, and anyone
who reaches either listener can read and write relationships, including a
task's record set. Put a listener that verifies the caller's SPIFFE ID in
front of the HTTP listener (a mesh sidecar), keep both of OpenFGA's own
listeners on loopback, and allow writes only to the service that owns the
relationships ([RS2](../kernel/known-limits.md#tatarus-relationship-openfga)).

## Hand the adapter to Gate 5

```rust
use std::time::Duration;
use tatarus_net::{Address, Client, Destination, ExpectedServer};
use tatarus_relationship::{RelationshipAdapter, StoreId};
use tatarus_relationship_openfga::{Mapping, ModelId, OpenFgaConfig, OpenFgaStore};

// `identity` is the workload's own identity source, and `openfga_id` the
// SPIFFE ID of the listener in front of OpenFGA.
let store_id = StoreId::parse("01M9MSQ4B71XJGJ63AEMMV57YH")?;
let mut store = OpenFgaStore::start(
    OpenFgaConfig {
        server: Destination {
            address: Address::from(openfga_address),
            expected: ExpectedServer::Exact(openfga_id),
        },
        store_id: store_id.clone(),
        model_id: ModelId::parse("01M9MSQ4CP1ESCJFZ3RQET91XX")?,
        mapping: Mapping::standard()?,
    },
    Client::new(identity),
)?;

// Refuse to start when the store or the model is not there. This also
// makes the connection, so that the first check does not pay for it.
store.probe(Duration::from_secs(5))?;

// Derive verified_tenant from the authenticated caller.
let mut gate = RelationshipAdapter::default().bind_scope(verified_tenant, store_id);
let outcome = gate.evaluate(&query, &mut store, now);
```

`OpenFgaStore::start` refuses a store id or a model id that is not one
OpenFGA issues (26 characters of `0-9` and `A-Z` without `I`, `L`, `O` and
`U`).

Keep one adapter per verified tenant and store. Replace the adapter
when the authorization model or mapping changes so cached decisions
from the previous configuration cannot carry over.

At startup, `probe` reads at most 1 MiB of model JSON and requires
`authorization_model.id` to match the configured ID. A missing or different
ID, malformed JSON, or an oversized response fails the probe. Check the
encoded response size when deploying large models. The server's storage
limit and the size of the JSON returned over HTTP can differ. The probe
does not review model logic or permissions.

A check blocks the calling thread until the answer or the deadline
([RS3](../kernel/known-limits.md#tatarus-relationship-openfga)). Clones of an
`OpenFgaStore` share its connections and have at most 32 checks in flight
between them. Threads that share one Gate 5 adapter share it as
`tatarus_relationship::SharedRelationshipAdapter`, each with its own clone of
the store. Their calls then wait for OpenFGA side by side. The processing server
does this. The adapter asks the store it was configured with, whatever store the
query names: a service with more than one store holds one adapter for each
([RS5](../kernel/known-limits.md#tatarus-relationship-openfga)).

## What each failure does to a call

The deadline of a check is 50 ms (`DEP-126`). A caller can ask for less and
never for more.

| What happened | The port's answer | The call |
| --- | --- | --- |
| No answer inside the deadline | `Timeout` | `503`. A read-only tool may be answered from an answer at most 5 s old (`DEP-128`, `DEP-129`). |
| Nothing listens, the handshake fails, the server proves another SPIFFE ID, the connection ends before the answer does | `Unavailable` | As above. |
| `429` or any `5xx`, or internal errors with no negative or invalid result | `Unavailable` | As above. |
| One question returns `false` and the other reports an internal error | `MalformedReply` | `503` even for a read-only tool. |
| OpenFGA reports that a question ran into its resolution limit | `TraversalLimitExceeded` | `503`, for a read-only tool too. |
| Any other status, an answer under another model or with no model header, a body that is not the contract's, a member that is `null`, a question OpenFGA calls invalid | `MalformedReply` | `503`, for a read-only tool too. |
| Both booleans, one of them `false` | The two booleans | `403`. |

A malformed reply or a traversal limit invalidates the cached answer for
that query. If the store then becomes unavailable, a read of that record
under the same task needs a fresh answer. Other cached queries keep their
original expiry.

## Run the tests against your OpenFGA

The ordinary suite uses a scripted server. The [Linux FIPS candidate](release-2-capability-pack.md)
runs four live tests with OpenFGA 1.23.0. To exercise your deployment
version locally, select its executable and run those tests explicitly.

```bash
TATARUS_OPENFGA_BIN=/path/to/openfga cargo test -p tatarus-relationship-openfga --test live_openfga -- --ignored --nocapture
```

They write the example model and tuples, check both answers for a person and
for a service, delete a tuple and see the next call denied, ask a question
the model does not define, ask one forty folders deep, measure 200 checks,
and stop OpenFGA. They were run by hand against OpenFGA 1.23.0 on one
development container (in-memory datastore, loopback, debug build): median
1.1 ms, 99th percentile 2.1 ms, slowest 4.1 ms. That is not a measurement of
your datastore or your network
([RS4](../kernel/known-limits.md#tatarus-relationship-openfga)).

Run them against the OpenFGA you deploy before you upgrade it: the adapter
refuses an answer with a member it does not know
([RS7](../kernel/known-limits.md#tatarus-relationship-openfga)).
