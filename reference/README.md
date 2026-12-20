# Nexus TatarusGate reference gateway

Run an agent's first governed tool call on a local machine. The gateway authenticates the caller, evaluates Cedar policy, checks the backend's tool descriptor against its pinned digest, and exchanges the caller's token for one bound to the egress certificate. The backend independently verifies the new token. Every decision leaves a signed record.

MIT-licensed. Covers a read-only slice of phases 0–2 with a single fixed tenant, issuer, caller, tool and backend. Includes a development issuer for offline reproduction.

## Run the disposable demo

From the repository root on Unix, use Python 3.12 with `venv`, OpenSSL and SQLite.

```sh
python3.12 -I reference/demo.py
```

The launcher installs the hash-locked wheels in a temporary environment, then runs the same [drill](tests/drill.py) as CI. Installation needs access to the wheels. The gateway and backend listen only on loopback, on ports chosen by the OS.

Look for three `PASS` lines. The first confirms that `catalog_lookup` returned `Model Context Protocol` (HTTP 200). The next confirms that the gateway refused the same transaction after revocation (HTTP 401). The last confirms verification of seven signed records and cleanup. A failed check exits with a nonzero status. To retain receipts or inspect individual responses, follow the manual steps below.

## Run the gateway

Use Python 3.12 with OpenSSL and SQLite. `init` requires a new state directory (default `.state`). The local CA and leaf certificates expire after one day. Run these commands from the repository root.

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
.venv/bin/python -m tatarusgate call --protocol MCP
```

The response contains HTTP 200, the text `Model Context Protocol`, and the receipt digest. The gateway accepts `tools/list` and `tools/call` on `POST /mcp/catalog` (revision `2025-11-25`). Canonical JSON is sent to the backend.

When updating an existing rig, restart both listeners and run `call` again. Use `verify` and `export` to inspect signed receipts.

The inventory fingerprint reproduces the pinned Nexus-Symbiote result for both a missing and an explicit null description. Live registration and backend listings allow an omitted description, require a string when present and reject unknown top-level fields. [Descriptor profile decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7404179139)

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

Recording is off by default. `--trace-json` writes JSON lines to stderr through a bounded queue. The exporter may drop spans under load; the signed receipt path is independent. Span attributes: HTTP method/status, validated MCP method, opaque user ID, enforcement mode, policy digest, receipt digest.

## Kill a transaction and verify the evidence

The commands above use the built-in demo transaction. Supply a lowercase UUID prefixed by `del-` to select a transaction explicitly. Use the same identifier to reproduce the refusal. The example uses `jq` to extract the receipt digest from the denied call.

```sh
txn=del-99481a0c-3e12-4b77-88c1-0029a8f71c44
.venv/bin/python -m tatarusgate revoke "$txn"
denied=$(.venv/bin/python -m tatarusgate call --txn "$txn") || test "$?" -eq 1
printf '%s\n' "$denied"
head=$(printf '%s\n' "$denied" | jq -er '
  select(.status == 401 and .response.error == "revoked_or_expired") | .receipt') &&
.venv/bin/python -m tatarusgate verify --head "$head" &&
  .venv/bin/python -m tatarusgate export --head "$head" > .state/receipts.jsonl
```

The revoked call returns HTTP 401 and the CLI exits with status 1. A new transaction can still read the catalog. Mints and the final decision check revocation inside SQLite write transactions. The kill survives a node restart. A read already accepted by the backend may finish.

In a fresh rig, the two successful requests, revocation and refused call above produce seven signed records. Each local record commits to a signed Nexus-Symbiote v1 receipt stored in the same transaction. Before writing the first JSONL line, `export` verifies every local signature, chain link and wire commitment in one SQLite snapshot. Receipts appended during verification are available on the next export.

By default, export requires the terminal digest from the last response. Retain that digest and the audit public key independently to verify or export a particular history. A shorter valid chain or one that has since grown fails the digest check. Without a retained digest, a valid prefix can pass verification.

```sh
.venv/bin/python -m tatarusgate verify --public-key /path/to/audit.pub --head EXPECTED_LOCAL_DIGEST
.venv/bin/python -m tatarusgate export --public-key /path/to/audit.pub --head EXPECTED_LOCAL_DIGEST > receipts.jsonl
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
| Request | Reject duplicate keys, ambiguous routing headers, unknown methods, browser origins, version mismatches and out-of-schema arguments. Bound the body to 1 MiB, JSON nesting to 32 and the document to 200,000 values and member names. |
| Policy | The built-in Cedar floor requires the read scope. The team policy must also permit. A Cedar exception or diagnostic error returns a signed denial. The signed route binds the Cedar text, floor digest and both pins. A replacement checks its keys and binds its listener before activating a reviewed generation. A superseded node refuses further mints and withholds pending results. |
| Downstream | Pin the TLS leaf before transmitting credentials. Fetch the served definition and verify its RFC 8785 digest on every call. Each HTTP request receives its own audience- and certificate-bound token. The child preserves the original subject and transaction, narrows scope to one read and expires by the parent's deadline. |
| Result | Only a response matching the requested public catalog entry is released. A backend outage or failed evidence write returns 503. A backend rejection of the gateway credential returns 403 with `backend_credential_rejected`. A policy refusal or pin mismatch also returns 403, with its own reason. |
| Record | A database transaction commits a hash-linked Ed25519 record before a result leaves the gateway. Once the call parses and validates, denials include its method and a daily keyed argument digest. An authenticated body read that times out records a 400 refusal. Local verification checks signatures, sequence, chain links and the signed commitment to the wire projection. |

For gateway decisions and mints, the exported receipt identifies the local route through its generation, the SHA-256 digest of its RFC 8785 payload, and the SHA-256 fingerprints of both verified reviewers' DER SubjectPublicKeyInfo keys. These fields describe the reference route envelope in `node/route.json`. A local revocation has no route. `action: token_mint` records a successful issue even if a later decision denies the call. The Symbiote `request_digest` field is empty for this MCP route. Argument correlation uses the keyed digest in the local record, which avoids publishing a guessable hash of catalog arguments.

## Rehearse a signed policy rollback

Before activating the candidate on the canary, the rollout replays its two baseline catalog reads against the proposed signed Cedar policy. The `shadow` field lists each changed decision with its local receipt digest, sequence and old and new Cedar outcomes. The gateway continues to enforce its active policy throughout replay.

From `reference/`, run the built-in denial drill or supply the UTF-8 Cedar team policy you want to qualify. Each invocation provisions a fresh local rig. Pass a new directory to retain its route envelopes, audit public keys and signed receipts.

```sh
rig_parent=$(mktemp -d)
.venv/bin/python -m tests.policy_rollout "$rig_parent/rollback"

printf '%s\n' 'permit(principal, action == Action::"read", resource == Tool::"catalog_lookup");' > "$rig_parent/team.cedar"
.venv/bin/python -m tests.policy_rollout --team-policy "$rig_parent/team.cedar" "$rig_parent/candidate"
```

The stable and canary listeners share a fixture gateway identity and a backend. Each listener group has its own audit key, evidence database and active generation. Two in-memory fixture reviewer keys sign each envelope. The qualifier pins the audit keys before starting the listeners. With generation 1 active, it establishes that the canary can read both public catalog entries, `MCP` and `A2A`, over mTLS. It then sends the same two reads through generation 2 with fresh transaction IDs. For each decision it checks the signed receipt chain against the transaction, the caller, the policy digest and the two reviewers. An allowed read must echo the JSON-RPC request ID, return the expected catalog value and have both token-mint receipts.

| Candidate observation | What reaches stable |
| --- | --- |
| Both reads succeed | The exact signed generation 2 envelope that passed on the canary. |
| A read has a verified denial or error | Both reviewers sign the entire generation 1 payload again at generation 3. Both recovery reads must succeed before that envelope reaches stable. Cedar evaluation failures and HTTP 5xx count as errors. |
| Baseline or recovery fails, or canary evidence is missing or unverifiable | Qualification stops before publication. Stable keeps its original generation. |

On a completed run, the JSON result gives the outcome, counts of allows, denials and errors, the published generation and digest, and each chain's count and final local receipt hash. With `--team-policy`, exit status 0 means promotion and 1 means the supplied policy was rejected and recovery succeeded. The built-in denial drill exits 0 after proving recovery. Invalid input or a failed check exits 2. If a failure occurs after the atomic replacement of stable’s restart envelope, stderr names the installed generation. A listener can still be serving the prior generation if activation failed. The retained rig records the restart envelope in `node/route.json` and the last activated generation in the `active` table of `node/evidence.db`.

Verified CI runs both paths and independently authenticates the exports with the pinned Nexus-Symbiote verifier. Each path produces 10 stable receipts. The built-in denial and healthy promotion produce 15 and 13 canary receipts respectively. Both probes exercise permitted reads of the two public catalog entries. A team policy that grants excessive access can also pass these probes. Authorization testing for a wider catalog requires expected-denial cases for the protected operations. Fleet traffic sampling, availability budgets, rollout timing and independent signer custody require deployment evidence. [Policy rollout in the specification](../docs/spec/architecture.md#authorization-and-policy)

## Run both Keycloak identity flows

From `reference/`, use Python 3.12 with the reference requirements installed and Java 21 on `PATH` or in `JAVA_HOME`. Download the upstream archive. The harness checks its SHA-256 before extraction and starts a disposable HTTPS realm on loopback. [Keycloak 26.8.2 release](https://github.com/keycloak/keycloak/releases/tag/26.8.2)

```sh
.venv/bin/python -m tests.keycloak_flows /path/to/keycloak-26.8.2.tar.gz
```

The scheduled client signs a private-key JWT to obtain its client-credentials grant. The interactive client signs in a fixture user with an authorization code, a nonce and PKCE S256. Keycloak must refuse a mismatched PKCE verifier before the client redeems a fresh code. The fixture issuer verifies the access token's signature, issuer, audience, client, scope and enrolled subject. It maps the service account to the registered owner SPIFFE ID and the user to an opaque handle. It issues a certificate-bound catalog token with its lifetime capped by the upstream credential. The refresh token stays with the interactive client.

Each flow reads the catalog through two TLS 1.3 mutual-authentication hops. The first eight signed receipts identify the originating subject and actor on both mints and each allowed call. The catalog also rejects a raw provider token.

The same run opens two trees from the user's sign-in. A resource client with its own private key and TLS trust anchor checks the provider's RFC 7662 endpoint every 60 seconds. The browser signs out while both certificate-bound catalog tokens still work. On the next inactive reply, the reference issuer commits the session closure and both tree revocations in one SQLite transaction. The gateway refuses both tokens, the issuer refuses renewal after reopening the database, and the independent service account still reads the catalog. The run verifies all 21 signed receipts, including one IdP revocation per tree, and prints the observed poll times, logout-to-refusal time and remaining token lifetime. Append `--ten-minute-session` to observe ten full intervals.

The fixture configures a 15-minute IdP access token and a 15-minute tree. Each catalog credential lives at most 60 seconds. The database stores a fingerprint of the most recently verified edge credential and a hashed session handle. An unavailable or malformed introspection response caps renewal at the earlier of the last edge expiry and the tree expiry. A delayed result for a superseded edge credential cannot close or reopen the current session. The reference process polls while it holds the verified access token in memory. Recovery of live polling after process restart belongs to the production Token Service integration. This single-host drill covers Keycloak. Entra, Okta, pushed IdP events, and propagation across gateways each need their own acceptance run. [Phase 1 roadmap](../docs/roadmap.md#phase-1--identity-delegation-and-durable-evidence)

## Compare a signed policy against recorded traffic

Start the reference gateway with `serve --record-policy-inputs` to opt into capture. Each final decision that reached Cedar adds its scope names and Cedar outcome to its signed local receipt. The existing opaque subject and workload identity supply the other decision inputs. The wire export keeps its existing fields. Scope names may reveal entitlements. Use the protected rig directory and apply the site's retention rules to its database and backups.

On a trusted reader, supply the two-reviewer candidate route envelope, the audit public key and the local terminal digest retained at the end of the capture window. The candidate must advance the active generation and keep the same catalog route and backend pins.

```sh
.venv/bin/python -m tatarusgate --state .state policy-shadow candidate.json \
  --public-key /path/to/audit.pub --head EXPECTED_LOCAL_DIGEST
```

The command authenticates the receipt chain, reproduces each recorded live Cedar outcome, then evaluates the candidate on those same inputs. Each changed request produces a JSONL `change` row. The final `summary` records the two policy digests, receipt head, and counts. `unrecorded` counts active-route decisions without a captured Cedar input, including early refusals and calls made with capture off. Mints are separate records. A comparison requires at least one captured decision. A bad signature, mismatched head or irreproducible baseline fails before the first report row is published. The candidate runs offline and receives no tokens, backend connection or activation authority.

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

The exchange signer runs inside the reference gateway. Development keys and evidence share the local operator's trust domain. Replacing local state, keys and the verifier's trust anchor can replace history. Separate human custody requires independently provisioned reviewer keys. SQLite provides single-host durability. Distributed STS, SPIRE, pushed revocation, quotas, replicated WAL, full protocol negotiation and production proxy integration remain release work.

[Coordination Merge Ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1)
