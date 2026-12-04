"""Check the gateway's OAuth discovery contract on the pinned Linux AMD64 agentgateway release."""

import argparse
import hashlib
import json
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.serialization import load_pem_public_key
from jwt.algorithms import ECAlgorithm

from tatarusgate import lab
from tatarusgate.identity import AUDIENCE, ISSUER
from tatarusgate.oauth import CATALOG_SCOPE

from .drill import free_port, stop, wait_for_listener
from .test_discovery import bearer_params, tls_request

SHA256 = "69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191"
METADATA_PATH = "/.well-known/oauth-protected-resource/mcp/catalog"


def config(node, jwks, port):
    tls = {"cert": str(node / "server.pem"), "key": str(node / "server.key"),
           "root": str(node / "ca.pem"), "minTLSVersion": "TLS_V1_3"}
    auth = {"mode": "strict", "issuer": ISSUER, "audiences": [AUDIENCE], "jwks": {"file": str(jwks)},
            "resourceMetadata": {"resource": AUDIENCE, "scopesSupported": [CATALOG_SCOPE],
                                 "bearerMethodsSupported": ["header"]}}
    return {
        "config": {"adminAddr": "127.0.0.1:0", "statsAddr": "127.0.0.1:0", "readinessAddr": "127.0.0.1:0"},
        "gateways": {"catalog": {"bindAddress": "127.0.0.1", "port": port, "protocol": "HTTPS", "tls": tls}},
        "routes": [{"name": "catalog", "gateways": "catalog", "policies": {"mcpAuthentication": auth},
                    "matches": [{"path": {"exact": path}} for path in ("/mcp/catalog", METADATA_PATH)],
                    "backends": [{"mcp": {"targets": []}}]}],
    }


def verify(binary):
    with binary.open("rb") as executable:
        if hashlib.file_digest(executable, "sha256").hexdigest() != SHA256:
            raise ValueError("agentgateway binary does not match the pinned v1.8.1 Linux AMD64 release")
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        state = root / "rig"
        lab.init(state)
        node, client = state / "node", state / "client"
        key = ECAlgorithm.to_jwk(load_pem_public_key((node / "issuer.pub").read_bytes()), as_dict=True)
        jwks = root / "jwks.json"
        jwks.write_text(json.dumps({"keys": [dict(key, kid="reference-issuer", alg="ES256")]}))
        port = free_port()
        log = stack.enter_context(tempfile.TemporaryFile(mode="w+"))
        gateway = subprocess.Popen([str(binary), "--config", json.dumps(config(node, jwks, port))],
                                   cwd=root, env={"HOME": str(root)}, stdout=log, stderr=subprocess.STDOUT)
        stack.callback(stop, gateway)
        try:
            wait_for_listener(gateway, port)
        except (RuntimeError, TimeoutError) as err:
            log.seek(0)
            raise RuntimeError(log.read()) from err

        ca, cert = client / "ca.pem", client / "client"
        status, headers, _ = tls_request(AUDIENCE, port, ca, cert, "POST")
        if status != 401:
            raise ValueError(f"expected an OAuth challenge, got HTTP {status}")
        uri = bearer_params(headers)["resource_metadata"]
        if uri != urlsplit(AUDIENCE)._replace(path=METADATA_PATH).geturl():
            raise ValueError(f"unexpected discovery location {uri}")
        status, headers, body = tls_request(uri, port, ca, cert)
        if status != 200 or headers.get_content_type() != "application/json":
            raise ValueError(f"metadata request returned HTTP {status} ({headers.get_content_type()})")
        doc = json.loads(body)
        expected = {"resource": AUDIENCE, "authorization_servers": [ISSUER],
                    "bearer_methods_supported": ["header"], "scopes_supported": [CATALOG_SCOPE]}
        if any(doc.get(field) != value for field, value in expected.items()):
            raise ValueError(f"incompatible protected resource metadata {doc}")
        print(json.dumps(expected, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agentgateway", type=Path)
    verify(parser.parse_args().agentgateway.resolve())
