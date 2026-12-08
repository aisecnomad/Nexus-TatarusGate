"""RFC 9728 discovery for the fixed MCP resources on the mTLS listeners."""

import json
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

CATALOG_SCOPE = "catalog:read"


class ProtectedResourceHandler(BaseHTTPRequestHandler):
    # Each listener uses its verifier's configured audience and issuer.
    resource: str
    authorization_server: str

    @property
    def metadata_uri(self):
        resource = urlsplit(self.resource)
        suffix = "" if resource.path in ("", "/") else resource.path
        return resource._replace(path="/.well-known/oauth-protected-resource" + suffix)

    def send_bearer_challenge(self, status, reason):
        if status == 401:
            detail = ', error="invalid_token"' if self.headers.get("Authorization") else ""
        elif status == 403 and reason == "insufficient_scope":
            detail = f', error="insufficient_scope", scope="{CATALOG_SCOPE}"'
        else:
            return
        self.send_header("WWW-Authenticate",
                         f'Bearer realm="reference", resource_metadata="{self.metadata_uri.geturl()}"{detail}')

    def do_GET(self):
        if self.path != self.metadata_uri.path:
            if self.path == urlsplit(self.resource).path:
                self.send_response(405)
                self.send_header("Allow", "POST")
            else:
                self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        metadata = {"resource": self.resource, "authorization_servers": [self.authorization_server],
                    "scopes_supported": [CATALOG_SCOPE], "bearer_methods_supported": ["header"]}
        data = json.dumps(metadata, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_HEAD = do_GET
