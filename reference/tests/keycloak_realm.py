"""A disposable HTTPS-only Keycloak realm for the Phase 1 identity acceptance run."""

import hashlib
import ipaddress
import json
import os
import secrets
import ssl
import subprocess
import tarfile
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.error import URLError
from urllib.request import HTTPSHandler, ProxyHandler, build_opener

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from tatarusgate import lab
from tatarusgate.oauth import CATALOG_SCOPE
from tests.drill import free_port

VERSION = "26.8.2"
ARCHIVE_SHA256 = "dd124787283918bc597628887168333465ee2a811a389e0003569e52be7e487f"
ARCHIVE_BYTES = 173_550_645
RESOURCE = "urn:tatarusgate:reference:exchange"
HUMAN_CLIENT = "catalog-interactive"
JOB_CLIENT = "catalog-job"
HUMAN_ID = "d5655ab1-e7d7-452c-bcf9-42bea1b9e08c"
JOB_ID = "7c5c9425-a01b-4e57-979f-4f946078003d"


def realm_config(origin, job_key, poll_key, password):
    scope = {"name": CATALOG_SCOPE, "protocol": "openid-connect", "attributes": {"include.in.token.scope": "true"},
             "protocolMappers": [
                 {"name": "subject", "protocol": "openid-connect", "protocolMapper": "oidc-sub-mapper",
                  "config": {"access.token.claim": "true"}},
                 {"name": "catalog-exchange", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                  "config": {"included.custom.audience": RESOURCE, "access.token.claim": "true",
                             "id.token.claim": "false"}},
             ]}
    common = {"enabled": True, "protocol": "openid-connect", "directAccessGrantsEnabled": False,
              "implicitFlowEnabled": False, "defaultClientScopes": [], "optionalClientScopes": [CATALOG_SCOPE]}
    def confidential(client_id, key, service_account):
        pem = lab.pub(key).decode("ascii").splitlines()
        return {**common, "clientId": client_id, "publicClient": False, "serviceAccountsEnabled": service_account,
                "standardFlowEnabled": False, "clientAuthenticatorType": "client-jwt",
                "attributes": {"jwt.credential.public.key": "".join(pem[1:-1]),
                               "token.endpoint.auth.signing.alg": "RS256"}}

    job = confidential(JOB_CLIENT, job_key, True)
    inspector = confidential(RESOURCE, poll_key, False)
    user = {**common, "clientId": HUMAN_CLIENT, "publicClient": True, "standardFlowEnabled": True,
            "serviceAccountsEnabled": False, "redirectUris": [origin + "/fixture/callback"],
            "attributes": {"pkce.code.challenge.method": "S256"}}
    return {"realm": "tatarus", "enabled": True, "sslRequired": "all", "registrationAllowed": False,
            "accessTokenLifespan": 15 * 60, "revokeRefreshToken": True, "refreshTokenMaxReuse": 0,
            "clientScopes": [scope], "clients": [job, user, inspector], "users": [
                {"id": HUMAN_ID, "username": "fixture-user", "email": "fixture@example.invalid",
                 "firstName": "Test", "lastName": "User", "emailVerified": True, "enabled": True,
                 "credentials": [{"type": "password", "value": password, "temporary": False}]},
                {"id": JOB_ID, "username": "service-account-" + JOB_CLIENT, "enabled": True,
                 "serviceAccountClientId": JOB_CLIENT},
            ]}


def make_tls(root):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = lab.certificate("Keycloak fixture CA", ca_key, None, ca_key, ca=True)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = lab.certificate("Keycloak fixture", key, ca, ca_key,
                           sans=[x509.IPAddress(ipaddress.ip_address("127.0.0.1"))],
                           usage=ExtendedKeyUsageOID.SERVER_AUTH)
    lab.write_key(root / "idp.key", key)
    (root / "idp.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    tls = ssl.create_default_context(cadata=ca.public_bytes(serialization.Encoding.PEM).decode("ascii"))
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    return tls


def unpack(root, archive):
    # Extract from the private copy we hashed, even if the caller's file changes in place.
    with archive.open("rb") as source, tempfile.TemporaryFile(dir=root) as verified:
        digest = hashlib.sha256()
        remaining = ARCHIVE_BYTES
        while remaining:
            block = source.read(min(remaining, 1024 * 1024))
            if not block:
                raise ValueError("incomplete Keycloak release archive")
            digest.update(block)
            verified.write(block)
            remaining -= len(block)
        if source.read(1) or digest.hexdigest() != ARCHIVE_SHA256:
            raise ValueError("Keycloak release archive digest mismatch")
        verified.seek(0)
        with tarfile.open(fileobj=verified, mode="r:gz") as distribution:
            distribution.extractall(root, filter="data")


@contextmanager
def start(root: Path, archive: Path):
    unpack(root, archive)
    home = root / ("keycloak-" + VERSION)
    port = free_port()
    origin = f"https://127.0.0.1:{port}"
    issuer = origin + "/realms/tatarus"
    tls = make_tls(root)
    job_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    poll_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    password = secrets.token_urlsafe(32)
    config = realm_config(origin, job_key, poll_key, password)
    imports = home / "data/import"
    imports.mkdir(parents=True, exist_ok=True)
    lab.write_secret(imports / "tatarus-realm.json", json.dumps(config).encode())
    command = [str(home / "bin/kc.sh"), "start", "--db=dev-file", "--import-realm", "--http-enabled=false",
               "--http-host=127.0.0.1", f"--https-port={port}", f"--hostname={origin}",
               "--https-protocols=TLSv1.3", f"--https-certificate-file={root / 'idp.pem'}",
               f"--https-certificate-key-file={root / 'idp.key'}"]
    env = {"PATH": os.defpath, "JAVA_OPTS_KC_HEAP": "-Xms128m -Xmx512m", "JAVA_OPTS_APPEND": "-XX:ActiveProcessorCount=2"}
    if "JAVA_HOME" in os.environ:
        env["JAVA_HOME"] = os.environ["JAVA_HOME"]
    with (root / "keycloak.log").open("xb") as output:
        process = subprocess.Popen(command, cwd=home, env=env, stdout=output, stderr=subprocess.STDOUT)
        try:
            opener = build_opener(ProxyHandler({}), HTTPSHandler(context=tls))
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("Keycloak exited during realm import or startup")
                try:
                    with opener.open(issuer + "/.well-known/openid-configuration", timeout=2) as response:
                        if json.load(response)["issuer"] == issuer:
                            break
                except (URLError, TimeoutError):
                    pass
                time.sleep(0.25)
            else:
                raise TimeoutError("Keycloak did not publish the configured HTTPS issuer")
            yield issuer, tls, job_key, poll_key, password
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
