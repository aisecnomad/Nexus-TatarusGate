# Pilot approved operations from a sandbox

This Unix pilot implements the egress decision for a serial proxy-shim pod.
The enforcement point owns the consumption records and connects to the
credential broker. The tool and shim receive no third-party credential.

## Prepare the isolated pod

Render the two stages separately. The renderer writes JSON to stdout and
never contacts a cluster. Provide the reviewed tool and shim image references
including registry, repository and SHA-256 digest, and the IPv4 address of
the private egress Service.

```sh
python3 -I deploy/sandbox/render.py isolation > isolation.json
python3 -I deploy/sandbox/render.py pod --server "$SERVER_IMAGE" \
  --shim "$SHIM_IMAGE" --egress "$EGRESS_SERVICE_IP" > pod.json
```

1. In a fresh pilot namespace with workload creation disabled, install the
   isolation objects first. Restrict policy, namespace and pod publication to
   administrators. Verify that the CNI permits only gateway ingress and egress
   to the enforcement point on TCP 8443. Check node-local services, metadata,
   DNS, IPv6 and service routing independently. Network policies are additive.
   The pod has no permitted DNS traffic. The enforcement point resolves only
   allowed destinations.
2. Require a Kata runtime with a node-enforced 64-PID limit and the SPIFFE
   CSI driver. Verify both images' signatures and provenance against the
   approved publisher and builder before scheduling. Pin the entire admitted
   pod template including mutations, block ephemeral containers and reject
   missing verification. The existing single-container admission rule cannot
   attest this two-container pod. Keep the pod offline until the deployment
   has an equivalent verifier for both images.
3. Enrol the shim in SPIRE by reviewed image, pod UID and workload identity.
   Only the shim gets the workload socket. Require mutual TLS at both peers.
   Tool and shim must use independent OS users. The two containers share a
   network namespace, so source IP alone cannot authenticate the shim.
4. Supply a shim implementation that accepts one inbound call at a time,
   attaches only its own handle at egress, closes connections between calls
   and terminates the call on timeout or revocation. The renderer assumes
   compatible reviewed images. The Rust gate does not implement the stdio
   translator, network listener or process termination.

## Connect the trusted egress boundary

Load the complete `egress::Policy` from the verified Registry for the server,
including the snapshot digest, permitted origins, tool-specific templates
and scopes. Use the workload and pod instance from the authenticated channel
for `Peer`. Never derive these from a forwarded header. This profile accepts
HTTPS on 443 and canonical path segments without query strings, escapes or
fragments. Review older prefix rules for compatibility. For example,
`/v1/accounts` covers `/v1/accounts/x` and excludes `/v1/accounts2`.
The complete URI, including its actual host, must fit in 2,048 bytes.
A trailing slash is valid only on a directory template. Its shortest
child must fit too. A `/` prefix covers paths such as `/v1`. Dispatch
requires a nonempty path and rejects a bare origin or a trailing slash.
Profiles disabling image signature or provenance checks now fail validation.

Install a trusted `egress::Authority` at the enforcement point. Its verifier
checks the Token Service signature and issuer, identity, active call,
revocation freshness and durable intent. The independent approval reader
verifies the exact ticket and current policy, recomputes H and renders the
approved outbound request from the pinned operation map. Both must deny
on unavailable state. Never deserialize a pod's claim as either result.
The integration tests supply fixture ports. A production adapter must
connect these functions to the actual authorities.

Call `ApprovedEgress::dispatch` with the authenticated peer, opaque handle,
proposed operation, trusted clock and usage number. The gate applies
these checks in order.

1. Checks the approved origin, tool, scope and path against the signed
   reservation. A wrong scope on a matching template for the same tool
   is refused. If only other tools match, the finding port receives one
   `ReservedOperationFinding` for the first match in Registry order.
2. Compares the entire request, including the body, with the independently
   rendered operation. Only the approved copy can reach the release adapter.
3. Persists the operation and token use before checking both authorities and
   time again. The release adapter receives a non-cloneable `Dispatch`.
   Bind each release to its subject, scope, approval and expiry. Pin the
   upstream origin, disable redirects and transport retries, and use only
   gateway-created headers. Record the outcome in the Receipt WAL.

Preserve the signed order of reservations and templates in the loader.
Use the finding's server entry, Registry digest and two zero-based indices
to identify the exact template. Correlate the public handle ID, operation
ID and use number with the receipt. Record each attempt separately.
Keep subjects, paths, request bodies and credential bytes out of findings.

## Recover or roll back

Call `egress::provision` once before issuance for a new pod. Choose a new
absolute path beneath a trusted, persistent, encrypted owner-only directory.
Keep this state outside the pod. Use one fenced writer and a filesystem
supporting exclusive create, directory locks and fsync. At every restart
call `ApprovedEgress::open` on the same path. An absent marker, insecure
permissions, competing writer or changed directory stops dispatch.
Protect the whole volume against rollback, deletion and alternate writer
paths independently. A local lock cannot fence a second copy of the store.

Usage one is the default. An explicit reviewed limit can allow up to 255
numbered uses. Preserve the ordinal on retry. Exhaustion or either existing
marker returns `Spent`. A crash between markers can consume a use with no
upstream effect. Never refund an ambiguous use. Reconcile unknown deliveries
by operation ID, ordinal, WAL and independent backend evidence. Require new
authority before repeating an unresolved operation.

Monitor storage errors, marker counts, inode headroom, refusal rates, findings
and unknown outcomes. Each new use consumes up to two files. There is no
automatic cleanup. On rollback stop ingress, drain calls, disable credential
release and retain the state and receipts. Retire a partition only after
revocation, expiry and review of unresolved operations. Keep a failed
partition closed until restored from a trusted current copy.

## Verify

```sh
cargo test --locked -p tatarus-shim -p tatarus-sandbox-model
python3 -B -m unittest discover -s deploy/sandbox
```

These tests cover the Rust decision and durable local storage, and inspect
rendered manifests. They do not establish deployed containment, credential
delivery, CNI behaviour or complete the Phase 3a exit gate.
