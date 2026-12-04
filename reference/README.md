# Nexus TatarusGate reference gateway

Run an agent's first governed tool call on a local machine. A client asks for a public catalog entry. The gateway authenticates the caller, evaluates two Cedar policies, checks the backend's live tool descriptor against its approved digest, and exchanges the caller's token for one bound to the gateway's egress certificate. The backend independently verifies the new token. Each token mint and decision leaves a signed record.

This MIT-licensed implementation covers a read-only slice of architecture phases 0–2. Its single tenant, issuer, caller, tool and downstream address are fixed. The client includes a development issuer so contributors can reproduce the entire exchange offline after installation.

## Run the gateway

Use Python 3.12 with OpenSSL and SQLite. From the repository root, create a virtual environment and initialize a disposable rig. Initialization requires a new state directory. It creates a one-day local CA and leaf certificates, an issuer, an exchange signer, an Ed25519 audit signer and the local evidence database. Two ephemeral fixture reviewers sign the route snapshot, then initialization discards their private keys.

```sh
cd reference
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements.txt
.venv/bin/python -m tatarusgate init
```

Run these in two terminals from `reference/`. Both listeners bind only to loopback.

```sh
.venv/bin/python -m tatarusgate backend
```

```sh
.venv/bin/python -m tatarusgate serve
```

From a third terminal in the same directory, list the pinned tool and call it.

```sh
.venv/bin/python -m tatarusgate call --list
.venv/bin/python -m tatarusgate call --protocol MCP --txn demo
```

The second response contains HTTP 200, the text `Model Context Protocol`, and the digest of the decision receipt. The gateway accepts the `tools/list` and `tools/call` JSON-RPC methods on `POST /mcp/catalog` with protocol revision `2025-11-25`. It sends canonical JSON to the backend. The tool accepts only the two documented catalog keys. This fixture covers those two methods of the MCP protocol.

The inventory fingerprint reproduces the pinned Nexus-Symbiote result for both a missing description and an explicit JSON null. Live registration and serving use a separate check. An omitted description is allowed. A present description must be a string. Registration and every observed backend listing reject an unknown top-level field. [Descriptor profile decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7404179139)

## Follow a call through the gateway and catalog

Both listeners accept one valid W3C version `00` HTTP `traceparent` after verifying the certificate-bound token. A refusal before authentication starts a fresh local trace. An absent, malformed or repeated header also starts a fresh trace. Each downstream request gets its own span ID. The gateway sends only `traceparent` as trace metadata, and each listener chooses sampling locally. Authenticated callers can reuse a trace ID across requests. Use the signed receipt digest to identify a decision and its verified `sub`, `actor` and `txn` fields to establish lineage. [W3C Trace Context](https://www.w3.org/TR/trace-context/)

The trace ID is always in the signed local mint and decision records. To inspect spans, start each listener with `--trace-json` in its own terminal. These commands use the private state directory created by `init`.

```sh
.venv/bin/python -m tatarusgate backend --trace-json 2> .state/catalog-spans.jsonl
```

```sh
.venv/bin/python -m tatarusgate serve --trace-json 2> .state/gateway-spans.jsonl
```

Run `.venv/bin/python -m tatarusgate call` in a third terminal. A successful call produces five spans with one trace ID. The gateway server span holds the same `tatarus.receipt_hash` as the CLI response. Its two client spans hold the local mint receipt hashes for `tools/list` and `tools/call`. Each has a matching catalog server span. Use the following command to see the parent-child relationships and receipt digests.

```sh
jq -r '[.context.trace_id, .context.span_id, .parent_id, .resource.attributes["service.name"], .attributes["mcp.method.name"], .attributes["tatarus.receipt_hash"]] | @tsv' .state/*-spans.jsonl
```

Recording is off by default. Enabling it writes JSON lines to standard error through a bounded in-memory queue. The exporter may drop spans under load. The signed receipt path is independent of that queue. Span attributes are limited to the HTTP method and status, validated MCP method, authenticated opaque user ID, enforcement mode, policy bundle digest and local receipt digest. This reference exercises MCP over HTTP with OpenTelemetry Python 1.45.3 and semantic conventions package 0.66b3. Cross-protocol propagation and GenAI model spans require the production adapters.

## Kill a transaction and verify the evidence

```sh
.venv/bin/python -m tatarusgate revoke demo
.venv/bin/python -m tatarusgate call --txn demo
.venv/bin/python -m tatarusgate verify
.venv/bin/python -m tatarusgate export > /tmp/tatarus-receipts.jsonl
```

The revoked call returns HTTP 401 and the CLI exits with status 1. A new transaction can still read the catalog. Mints and the final decision check revocation inside SQLite write transactions. The kill survives a node restart. A read already accepted by the backend may finish.

In a fresh rig, the two successful requests, revocation and refused call above produce seven signed records. Each local record commits to a signed Nexus-Symbiote v1 receipt stored in the same transaction. The JSONL export is that wire format. A verifier can take its trusted audit public key from a separate path. Retaining a terminal digest externally lets the verifier detect removal of the tail.

```sh
.venv/bin/python -m tatarusgate verify --public-key /path/to/audit.pub --head EXPECTED_LOCAL_DIGEST
```

Keys, pins and the SQLite database live in `.state/`, which Git ignores. Create a fresh rig under a new path after certificate expiry. Pass `--state PATH` before the command in every terminal. Stop either service with Ctrl-C.

## Discover the OAuth resource

A POST without a bearer token returns HTTP 401. Its `WWW-Authenticate` header gives the absolute URL of the protected resource metadata. Follow that URL with the same client certificate. The reference maps the gateway's configured HTTPS origin to a loopback listener on port 9443. With a newly initialized rig and both services running, the following commands exercise the exchange with hostname verification enabled.

```sh
gateway_curl() {
  curl --silent --show-error --noproxy '*' \
    --cacert .state/client/ca.pem --cert .state/client/client.pem --key .state/client/client.key \
    --connect-to gateway.tatarusgate.test:443:127.0.0.1:9443 "$@"
}
gateway_curl --include --request POST https://gateway.tatarusgate.test/mcp/catalog
gateway_curl https://gateway.tatarusgate.test/.well-known/oauth-protected-resource/mcp/catalog
```

| Listener | Token audience and metadata `resource` | Advertised authorization server |
| --- | --- | --- |
| Gateway | `https://gateway.tatarusgate.test/mcp/catalog` | `https://issuer.tatarusgate.test` |
| Catalog backend | `https://catalog.tatarusgate.test/mcp/catalog` | `https://exchange.tatarusgate.test` |

Both documents advertise the `catalog:read` scope and the HTTP Authorization header for bearer tokens. A valid token missing that scope receives HTTP 403 with `error="insufficient_scope"` and `scope="catalog:read"` in the challenge. The issuer URLs identify local fixture signers. The rig issues tokens in-process. Existing rigs with IP-only server certificates can read the same metadata path over their verified loopback IP, or initialize a fresh rig to use the DNS names. [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html)

The reference CI also follows the challenge on an unmodified Rust agentgateway v1.8.1 listener and checks the four discovery fields above. To repeat this compatibility test on Linux AMD64, pass the release executable to `.venv/bin/python -m tests.verify_agentgateway_discovery /path/to/agentgateway` from `reference/`. The test verifies the binary's SHA-256 digest before starting it and uses a temporary mTLS identity and a local JWKS file. [Pinned agentgateway release](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1)

## Decision and failure behavior

| Check | Behavior on the reference route |
| --- | --- |
| Caller and token | TLS 1.3 mutual authentication, pinned issuer and ES256 key, single audience, access-token type, opaque subject, actor, client registration, instance, certificate binding and at most 60 seconds of validity. The fixture registry maps exactly one client identity to one pod. |
| Request | Reject duplicate keys, ambiguous routing headers, unknown methods, browser origins, version mismatches and out-of-schema arguments. Bound the body to 1 MiB and JSON nesting to 32. |
| Policy | The built-in Cedar floor requires the read scope. The team policy must also permit. A Cedar exception or diagnostic error returns a signed denial. The signed route binds the Cedar text, floor digest and both pins. A replacement checks its keys and binds its listener before activating a reviewed generation. A superseded node refuses further mints and withholds pending results. |
| Downstream | Pin the TLS leaf before transmitting credentials. Fetch the served definition and verify its RFC 8785 digest on every call. Each HTTP request receives its own audience- and certificate-bound token. The child preserves the original subject and transaction, narrows scope to one read and expires by the parent's deadline. |
| Result | Only a response matching the requested public catalog entry is released. A backend outage or failed evidence write returns 503. A backend rejection of the gateway credential returns 403 with `backend_credential_rejected`. A policy refusal or pin mismatch also returns 403, with its own reason. |
| Record | A database transaction commits a hash-linked Ed25519 record before a result leaves the gateway. Once the call parses and validates, denials include its method and a daily keyed argument digest. An authenticated body read that times out records a 400 refusal. Local verification checks signatures, sequence, chain links and the signed commitment to the wire projection. |

For gateway decisions and mints, the exported receipt identifies the local route through its generation, the SHA-256 digest of its RFC 8785 payload, and the SHA-256 fingerprints of both verified reviewers' DER SubjectPublicKeyInfo keys. These fields describe the reference route envelope in `node/route.json`. A local revocation has no route. `action: token_mint` records a successful issue even if a later decision denies the call. The Symbiote `request_digest` field is empty for this MCP route. Argument correlation uses the keyed digest in the local record, which avoids publishing a guessable hash of catalog arguments.

## Rehearse a signed policy rollback

From `reference/`, run the drill on a disposable rig. With no argument it uses temporary storage. To retain the signed receipts and the final route envelopes, give it a new directory.

```sh
rig_parent=$(mktemp -d)
.venv/bin/python -m tests.policy_rollout "$rig_parent/rollout"
```

The drill launches the gateway CLI as separate stable and canary processes. They share the fixture gateway identity and catalog backend. Each has its own audit key, receipt database and active generation. Two in-memory fixture reviewers sign the snapshots. Their private keys stay with the drill process.

| Generation | Canary | Stable |
| --- | --- | --- |
| 1 | A governed catalog call succeeds. | The same call succeeds. |
| 2 | A signed team policy denies that call. Replaying the signed generation 1 is refused. | Generation 1 keeps serving and its restart configuration stays intact. |
| 3 | Both reviewers sign the original policy at the higher generation. The call succeeds. | The same signed bytes reach stable after the canary succeeds. The superseded listeners return HTTP 503. |

The JSON summary gives the restored digest and the terminal receipt hash for each chain. A passing drill produces ten stable receipts and eight canary receipts. Verified CI runs it for pull requests, pushes to main and `v*` release tags. The pinned Nexus-Symbiote verifier checks both exported chains against their respective public keys and expected counts. This exercises local policy recovery. Cluster-wide rollout timing and signer custody in separate administrative domains require deployment evidence. [Rollback rules in the specification](../docs/spec/architecture.md#enforcement-modes)

## Acceptance evidence and deployment limits

```sh
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python tests/drill.py /tmp/new-tatarus-rig
```

The drill starts the gateway and backend as separate processes, asserts the responses and terminal digest, writes `receipts.jsonl` into the new rig directory, then stops both listeners. CI installs the verifier in an isolated environment from its pinned source revision and hash-locked dependencies. To repeat that check locally, set `symbiote` to a checkout of the revision linked below and `rig` to the drill directory.

```sh
python3.12 -m venv .verifier-venv
.verifier-venv/bin/python -I -m pip install --isolated --only-binary=:all: --require-hashes -r "$symbiote/requirements-action.lock"
.verifier-venv/bin/python -I -m pip install --isolated --no-index --no-deps --no-build-isolation "$symbiote"
.verifier-venv/bin/python -I tests/verify_symbiote.py "$rig/receipts.jsonl" "$rig/audit.pub"
.verifier-venv/bin/python -I tests/verify_pin_contract.py ../tests/fixtures/contracts/symbiote-tool-pins/vectors.json --source-commit "$(git -C "$symbiote" rev-parse HEAD)"
```

The suite opens real TLS connections to both processes' server implementations. It covers token narrowing and binding, wrong audiences, floor and team denials, evaluation errors, live descriptor and certificate drift, malformed data, scoped revocation, concurrent appends, modified receipts and dependency failures. The pin vectors were generated with Nexus-Symbiote's `tool_definition_digest`. Its independent `verify_receipt_chain` verifier authenticated the seven-record drill using the rig's public key. Both checks used [Nexus-Symbiote at 76c28be](https://github.com/aisecnomad/Nexus-Symbiote/tree/76c28bebd417f8ea55000740bf7dd1e762b40a1a).

The development keys, reviewer trust anchors and evidence store share the local operator's trust domain. The two fixture signatures exercise cryptographic verification. Separate human custody requires independently provisioned reviewer keys in a deployment. The exchange signer runs inside the reference gateway. SQLite provides single-host durability. Replacing local state, keys and the verifier's trust anchor can replace history. The services implement one closed catalog and an application-specific response validator. Distributed STS, SPIRE enrollment, distributed configuration rollout, pushed revocation with freshness heartbeats, quotas, a replicated dispatch WAL, full protocol negotiation and production proxy integration remain release work. High-impact actions also require the approval service, operation templates, sandbox, vault and deployment acceptance tests.

Use the shared issue to coordinate production work, record the owning session and link checked commits. [Coordination Merge Ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1)
