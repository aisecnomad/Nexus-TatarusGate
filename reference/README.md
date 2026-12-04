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
| Policy | The built-in Cedar floor requires the read scope. The team policy must also permit. Any evaluator diagnostic error denies, even when a separate rule permits. The signed route binds the Cedar text, floor digest and both pins. Activation checks two distinct Ed25519 reviewer signatures, expiry and the highest locally accepted generation. A superseded node refuses further mints and withholds pending results. |
| Downstream | Pin the TLS leaf before transmitting credentials. Fetch the served definition and verify its RFC 8785 digest on every call. Each HTTP request receives its own audience- and certificate-bound token. The child preserves the original subject and transaction, narrows scope to one read and expires by the parent's deadline. |
| Result | Only a response matching the requested public catalog entry is released. A backend outage or failed evidence write returns 503. A policy refusal or pin mismatch returns 403. |
| Record | A single database transaction appends a hash-linked Ed25519 record before a result leaves the gateway. Argument evidence uses a keyed digest. Local verification checks signatures, sequence, chain links and the signed commitment to the wire projection. |

## Acceptance evidence and deployment limits

```sh
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python tests/drill.py /tmp/new-tatarus-rig
```

The drill starts the gateway and backend as separate processes, asserts the responses and terminal digest, writes `receipts.jsonl` into the new rig directory, then stops both listeners. Run `tests/verify_symbiote.py RECEIPTS TRUSTED_PUBLIC_KEY` in a separate environment containing the pinned Nexus-Symbiote version below to repeat external verification.

The suite opens real TLS connections to both processes' server implementations. It covers token narrowing and binding, wrong audiences, floor and team denials, evaluation errors, live descriptor and certificate drift, malformed data, scoped revocation, concurrent appends, modified receipts and dependency failures. The pin vectors were generated with Nexus-Symbiote's `tool_definition_digest`. Its independent `verify_receipt_chain` verifier authenticated the seven-record drill using the rig's public key. Both checks used [Nexus-Symbiote at 76c28be](https://github.com/aisecnomad/Nexus-Symbiote/tree/76c28bebd417f8ea55000740bf7dd1e762b40a1a).

The development keys, reviewer trust anchors and evidence store share the local operator's trust domain. The two fixture signatures exercise cryptographic verification. Separate human custody requires independently provisioned reviewer keys in a deployment. The exchange signer runs inside the reference gateway. SQLite provides single-host durability. Replacing local state, keys and the verifier's trust anchor can replace history. The services implement one closed catalog and an application-specific response validator. Distributed STS, SPIRE enrollment, distributed configuration rollout, pushed revocation with freshness heartbeats, quotas, a replicated dispatch WAL, full protocol negotiation and production proxy integration remain release work. High-impact actions also require the approval service, operation templates, sandbox, vault and deployment acceptance tests.

Use the shared issue to coordinate production work, record the owning session and link checked commits. [Coordination Merge Ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1)
