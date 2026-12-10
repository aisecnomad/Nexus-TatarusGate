"""Local fixture issuer, PKI and read client. Keys are scoped to one disposable rig."""

import http.client
import ipaddress
import json
import os
import ssl
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import rfc8785

from . import evidence
from .config import sign
from .identity import (ACTOR, AUDIENCE, CLIENT, EGRESS, ISSUER, LEAF_AUDIENCE, POD,
                       is_canonical_txn, is_reference_subject, low_s, thumbprint)
from .oauth import CATALOG_SCOPE
from .policy import FLOOR, TEAM
from .protocol import TOOL, VERSION, admission_pin, digest

PEM = serialization.Encoding.PEM
SUBJECT = "usr_0123456789abcdef"


def write_secret(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def write_key(path, key):
    write_secret(path, key.private_bytes(PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))


def pub(key):
    return key.public_key().public_bytes(PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def certificate(name, key, authority, ca_key, ca=False, sans=(), usage=None):
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (x509.CertificateBuilder().subject_name(subject)
               .issuer_name(authority.subject if authority else subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca, 0 if ca else None), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
               .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, False, False), True))
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), False)
    if usage:
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), False)
    return builder.sign(ca_key, hashes.SHA256())


def init(root, *, reviewers=None):
    """Create a new rig. A rollout drill can supply two in-memory fixture reviewers."""
    pin = admission_pin(TOOL)
    if reviewers is None:
        reviewers = (ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate())
    if (len(reviewers) != 2 or not all(isinstance(key, ed25519.Ed25519PrivateKey) for key in reviewers)
            or reviewers[0].public_key().public_bytes_raw() == reviewers[1].public_key().public_bytes_raw()):
        raise ValueError("two distinct Ed25519 fixture reviewers required")
    root.mkdir(mode=0o700)  # Exclusive creation protects an existing rig.
    node, client = root / "node", root / "client"
    node.mkdir(mode=0o700)
    client.mkdir(mode=0o700)
    backend = root / "backend"
    backend.mkdir(mode=0o700)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = certificate("TatarusGate reference CA", ca_key, None, ca_key, ca=True)
    loopback = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
    for directory, role, sans, usage in [
        (node, "server", [loopback, x509.DNSName(urlsplit(AUDIENCE).hostname)], ExtendedKeyUsageOID.SERVER_AUTH),
        (backend, "server", [loopback, x509.DNSName(urlsplit(LEAF_AUDIENCE).hostname)], ExtendedKeyUsageOID.SERVER_AUTH),
        (node, "egress", [x509.UniformResourceIdentifier(EGRESS)], ExtendedKeyUsageOID.CLIENT_AUTH),
        (client, "client", [x509.UniformResourceIdentifier(ACTOR)], ExtendedKeyUsageOID.CLIENT_AUTH),
    ]:
        key = ec.generate_private_key(ec.SECP256R1())
        cert = certificate(role, key, ca, ca_key, sans=sans, usage=usage)
        write_key(directory / (role + ".key"), key)
        (directory / (role + ".pem")).write_bytes(cert.public_bytes(PEM))
        (directory / "ca.pem").write_bytes(ca.public_bytes(PEM))
    leaf = x509.load_pem_x509_certificate((backend / "server.pem").read_bytes())
    backend_pin = thumbprint(leaf.public_bytes(serialization.Encoding.DER))
    exchange = ec.generate_private_key(ec.SECP256R1())
    write_key(node / "exchange.key", exchange)
    (backend / "exchange.pub").write_bytes(pub(exchange))
    issuer = ec.generate_private_key(ec.SECP256R1())
    write_key(client / "issuer.key", issuer)
    (node / "issuer.pub").write_bytes(pub(issuer))
    signer = ed25519.Ed25519PrivateKey.generate()
    write_key(node / "audit.key", signer)
    (root / "audit.pub").write_bytes(pub(signer))
    write_secret(node / "arguments.key", os.urandom(32))
    payload = {"route": "/mcp/catalog", "generation": 1, "expires": int(time.time()) + 86400,
               "floor": digest(FLOOR), "team": TEAM, "pin": pin, "backend": backend_pin}
    signatures = []
    for i, reviewer in enumerate(reviewers, 1):
        (node / f"reviewer-{i}.pub").write_bytes(pub(reviewer))
        signatures.append(sign(payload, reviewer))
    (node / "route.json").write_bytes(rfc8785.dumps({"payload": payload, "signatures": signatures}))
    evidence.initialize(node / "evidence.db")
    evidence.sync_anchor(node / "evidence.db", signer, anchor_path=node / evidence.ANCHOR_FILENAME)


def new_txn() -> str:
    return f"del-{uuid.uuid4()}"


def issue(client, txn, scope=CATALOG_SCOPE, *, subject=SUBJECT, expires_at=None):
    if not is_canonical_txn(txn):
        raise ValueError("invalid transaction identifier")
    if not is_reference_subject(subject):
        raise ValueError("invalid reference subject")
    cert = x509.load_pem_x509_certificate((client / "client.pem").read_bytes())
    now = int(time.time())
    if expires_at is not None and (type(expires_at) is not int or expires_at <= now):
        raise ValueError("upstream credential has expired")
    expires = min(now + 60, expires_at) if expires_at is not None else now + 60
    claims = {"iss": ISSUER, "sub": subject, "aud": AUDIENCE,
              "client_id": CLIENT, "iat": now, "exp": expires, "jti": str(uuid.uuid4()),
              "txn": txn, "scope": scope, "hops_left": 0, "pod_uid": POD, "act": {"sub": ACTOR},
              "cnf": {"x5t#S256": thumbprint(cert.public_bytes(serialization.Encoding.DER))}}
    return low_s(jwt.encode(claims, (client / "issuer.key").read_bytes(), algorithm="ES256",
                            headers={"typ": "at+jwt", "kid": "reference-issuer"}))


def post(client, port, token, body, headers=None):
    tls = ssl.create_default_context(cafile=str(client / "ca.pem"))
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(str(client / "client.pem"), str(client / "client.key"))
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=5)
    try:
        conn.request("POST", "/mcp/catalog", body=body, headers={
            "Content-Type": "application/json", "Authorization": "Bearer " + token,
            "MCP-Protocol-Version": VERSION, **(headers or {}),
        })
        response = conn.getresponse()
        return response.status, json.loads(response.read()), response.getheader("Tatarus-Receipt")
    finally:
        conn.close()
