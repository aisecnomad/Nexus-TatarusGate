"""Join the authenticated root and one installed connector observation to the audited read."""

import base64
import hashlib
import ssl
import subprocess

from claim_collect import rc3
from claim_installation import _context
import kind_read as commission


REFUSED = "commissioned delegation evidence refused"
MARKER = b"TATARUS_DELEGATION_V1"
ISSUANCE = b"TATARUS_ISSUANCE_V1"
ISSUER_CONTROLS = {
    "extra_audience": "audience_array_rejected",
    "wider_scope": "scope_exceeds_grant",
    "later_expiry": "expiry_exceeds_parent",
}
LOG_LIMIT = 64 * 1024
OBSERVATION_LIMIT = 2048  # MAX_OBSERVATION_BYTES in the connector
CERT_LIMIT = 64 * 1024

# Review these pins with commission_fixture::signed_catalog and Tool::GetRecord.
# Neither a token nor its mint can nominate its own destination or permissions.
AGENT = "refund-agent"
CONNECTOR = "records-connector"
AUDIENCE = "https://records.internal/mcp"
ISSUER = "https://tokens.dev.example"
READ_PIN = "9d0d5f976578d7e0908e3bf8bf7d8b23a936b380c4ec4be62013d5db6b38a492"
CONTROLS = {
    "extra_audience": "audience_mismatch",
    "wider_scope": "insufficient_scope",
    "later_expiry": "expired_or_invalid_window",
    "wrong_key": "sender_constraint_mismatch",
}
TOKEN_FIELDS = {"jti_sha256", "issued_ms", "expires_ms", "caller_key_sha256", "bound_key_sha256"}
CHILD_FIELDS = TOKEN_FIELDS | {"txn_sha256", "issuer", "audience", "granted_scopes", "checks"}


def _require(condition):
    if not condition:
        raise ValueError(REFUSED)


def _leaf(fixture, role):
    """Hash only the DER leaf of the issued, already authenticated SVID."""
    path = fixture / "identities" / role / "tls.crt"
    _require(path.is_absolute() and path.resolve(strict=True) == path)
    _, chain = commission._snapshot_regular(path, limit=CERT_LIMIT)
    head = b"-----BEGIN CERTIFICATE-----\n"
    end = b"\n-----END CERTIFICATE-----"
    first, separator, _ = chain.replace(b"\r\n", b"\n").partition(end)
    _require(separator and first.startswith(head))
    # Validate the certificate encoding independently of the observation.
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=(first + end + b"\n").decode("ascii"))
    der = base64.b64decode(first[len(head):].replace(b"\n", b""), validate=True)
    return hashlib.sha256(der).hexdigest()


def _observation(kube, fixture, role, marker):
    """Require a complete log so a truncated tail cannot hide a second marker."""
    _require(isinstance(kube, list) and len(kube) == 9)
    _context(kube, fixture)  # exact disposable kubeconfig, context and release namespace
    code, raw = commission.bounded_output(
        [*kube, "logs", commission.stateful_pod_name(role), "-c", role, "--tail=-1"],
        LOG_LIMIT, 30,
    )
    _require(type(code) is int and code == 0 and isinstance(raw, bytes)
             and len(raw) <= LOG_LIMIT and raw.count(marker) == 1)
    prefix = marker + b" "
    # Each process must write exactly one complete marker on its own line.
    (line,) = (part for part in raw.split(b"\n")[:-1] if part.startswith(prefix))
    data = line[len(prefix):]
    _require(0 < len(data) <= OBSERVATION_LIMIT)
    return commission.strict_json(data)


def _connector(kube, fixture):
    child = _observation(kube, fixture, "connector", MARKER)
    _require(isinstance(child, dict) and child.keys() == CHILD_FIELDS and child["checks"] == CONTROLS)
    return child


def _read_mints(records, transaction):
    """Reuse the signed read join. Do not rely on an exporter's record order."""
    _require(isinstance(records, list) and len(records) == 4)
    found = {kind: [] for kind in commission.READ_RECORDS}
    for record in records:
        _require(record["replicas"] == sorted(commission.WAL_IDENTITIES))
        found[record["kind"]].append(record)
    commission._check_read_records(found, transaction)
    intent = found["dispatch_intent"][0]["statement"]
    _require(intent["backend"] == CONNECTOR and intent["tool"] == "get_record"
             and intent["tool_pin"] == READ_PIN and intent["high_impact"] is False)
    mints = [entry["statement"] for entry in found["mint_record"]]
    root, child = sorted(mints, key=lambda mint: "operation_id" in mint)
    return root, child


def _match(observation, mint, thumbprint):
    # The WAL time is the Token Service's millisecond mint clock. Both JWT
    # NumericDates are whole seconds. Neither expiry is inferred from that clock.
    issued, expires = observation["issued_ms"], observation["expires_ms"]
    _require(type(issued) is int and type(expires) is int
             and issued % 1000 == expires % 1000 == 0 and 0 < issued < expires <= issued + 60_000
             and issued <= mint["time"] < issued + 1000
             and observation["jti_sha256"] == hashlib.sha256(mint["jti"].encode("ascii")).hexdigest()
             and observation["caller_key_sha256"] == observation["bound_key_sha256"] == thumbprint)


def collect(kube, fixture, parent, records, transaction):
    """Use only a successful root presentation and the verified entries from audit_export.

    The parent bearer was checked at the processor. The connector exercised
    its own verifier on the actual signed child with one changed input per
    control. Neither a missing observation nor a transport error is a denial.
    """
    try:
        _require(isinstance(parent, dict) and parent.keys() == TOKEN_FIELDS)
        root, minted = _read_mints(records, transaction)
        _match(parent, root, _leaf(fixture, "agent"))
        child = _connector(kube, fixture)
        _require(child["txn_sha256"] == hashlib.sha256(transaction.encode("ascii")).hexdigest()
                 and child["issuer"] == ISSUER and child["audience"] == minted["audience"] == AUDIENCE
                 and child["granted_scopes"] == minted["scope"] == ["records:read"])
        _match(child, minted, _leaf(fixture, "envoy-client"))
        # Negative controls at the receiver alone cannot establish that
        # the issuer refused an expanded grant or a child outliving its parent.
        issued = _observation(kube, fixture, "tokend", ISSUANCE)
        _require(issued == {"txn_sha256": child["txn_sha256"], "jti_sha256": child["jti_sha256"],
                            "checks": ISSUER_CONTROLS})
        _require(parent["caller_key_sha256"] != child["caller_key_sha256"])
        hop = {
            "id": "exchange-1", "callee_kind": "tool", "parent_audience": AGENT,
            "parent_scopes": root["scope"], "audiences": [CONNECTOR], "expected_audience": CONNECTOR,
            "parent_issued_ms": parent["issued_ms"], "parent_expires_ms": parent["expires_ms"],
            "issued_ms": child["issued_ms"], "expires_ms": child["expires_ms"],
            "caller_key_sha256": child["caller_key_sha256"], "bound_key_sha256": child["bound_key_sha256"],
            "granted_scopes": child["granted_scopes"], "permitted_scopes": ["records:read"],
        }
        controls = {**issued["checks"], "wrong_key": child["checks"]["wrong_key"]}
        return rc3({AGENT: ["a2a:invoke"], CONNECTOR: ["records:read"]}, [hop],
                   {case: [{"accepted": False}] for case in controls})
    except (commission.ExportRefused, OSError, subprocess.SubprocessError, RuntimeError, ValueError,
            KeyError, AttributeError, TypeError, RecursionError, OverflowError):
        # Never include connector logs, a raw identifier or a credential in diagnostics.
        raise RuntimeError(REFUSED) from None
