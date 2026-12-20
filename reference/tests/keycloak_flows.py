"""Run the two Phase 1 Keycloak grants through the signed reference catalog over mTLS."""

import argparse
import base64
import hashlib
import http.cookiejar
import json
import secrets
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

import jwt
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

from tatarusgate import evidence, lab
from tatarusgate.identity import ACTOR, SERVICE_SUBJECT
from tatarusgate.oauth import CATALOG_SCOPE
from tatarusgate.protocol import unique
from tatarusgate.sessions import EdgeGrant, SessionTrees
from tests import keycloak_realm as realm
from tests.keycloak_sessions import session_drill
from tests.drill import start_listener


class StopRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.actions = []

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "form" and fields.get("id") == "kc-form-login" and fields.get("method", "").lower() == "post":
            self.actions.append(fields.get("action"))


class Provider:
    def __init__(self, issuer, tls):
        self.issuer = issuer
        self.origin = issuer.removesuffix("/realms/tatarus")
        self.tokens = issuer + "/protocol/openid-connect/token"
        self.service = build_opener(ProxyHandler({}), HTTPSHandler(context=tls), StopRedirect())
        self.browser = build_opener(ProxyHandler({}), HTTPSHandler(context=tls), StopRedirect(),
                                    HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.keys = self.document(issuer + "/protocol/openid-connect/certs")["keys"]

    def request(self, url, data=None, *, status=200, browser=False):
        if urlsplit(url)[:2] != urlsplit(self.origin)[:2]:
            raise ValueError("unexpected Keycloak origin")
        request = Request(url, None if data is None else urlencode(data).encode("ascii"))
        try:
            response = (self.browser if browser else self.service).open(request, timeout=10)
        except HTTPError as exc:
            response = exc
        with response:
            if response.status != status:
                raise ValueError(f"Keycloak returned HTTP {response.status} for {urlsplit(url).path}, expected {status}")
            body = response.read(512 * 1024 + 1)
            if len(body) > 512 * 1024:
                raise ValueError("Keycloak response exceeds the fixture limit")
            return response.headers, body

    def document(self, url, data=None):
        headers, body = self.request(url, data)
        if headers.get_content_type() != "application/json":
            raise ValueError("unexpected Keycloak response media type")
        return json.loads(body, object_pairs_hook=unique)

    def verify(self, token, audience):
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise ValueError("unexpected Keycloak signing algorithm or key ID")
        matches = [key for key in self.keys if key.get("kid") == header["kid"] and key.get("kty") == "RSA"
                   and key.get("use") == "sig" and key.get("alg") == "RS256"]
        if len(matches) != 1:
            raise ValueError("Keycloak signing key is absent or ambiguous")
        return jwt.decode(token, jwt.PyJWK.from_dict(matches[0]).key, algorithms=["RS256"],
                          issuer=self.issuer, audience=audience,
                          options={"strict_aud": True, "require": ["iss", "sub", "aud", "iat", "exp", "azp"]})

    def client_auth(self, client_id, private_key):
        now = int(time.time())
        assertion = jwt.encode({"iss": client_id, "sub": client_id, "aud": self.tokens,
                                "iat": now, "exp": now + 30, "jti": str(uuid.uuid4())},
                               private_key, algorithm="RS256")
        return {"client_id": client_id, "client_assertion": assertion,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}

    def client_credentials(self, private_key):
        response = self.document(self.tokens, {"grant_type": "client_credentials", "scope": CATALOG_SCOPE,
                                               **self.client_auth(realm.JOB_CLIENT, private_key)})
        return response["access_token"]

    def introspect(self, access_token, poll_key):
        return self.document(self.tokens + "/introspect", {"token": access_token, "token_type_hint": "access_token",
                                                          **self.client_auth(realm.RESOURCE, poll_key)})

    def logout(self, refresh_token):
        self.request(self.issuer + "/protocol/openid-connect/logout",
                     {"client_id": realm.HUMAN_CLIENT, "refresh_token": refresh_token}, status=204)

    def login_code(self, password, redirect, nonce, verifier):
        state = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()
        query = urlencode({"client_id": realm.HUMAN_CLIENT, "response_type": "code", "redirect_uri": redirect,
                           "scope": "openid " + CATALOG_SCOPE, "state": state, "nonce": nonce, "prompt": "login",
                           "code_challenge": challenge, "code_challenge_method": "S256"})
        _, html = self.request(self.issuer + "/protocol/openid-connect/auth?" + query, browser=True)
        form = LoginForm()
        form.feed(html.decode("utf-8"))
        if len(form.actions) != 1 or not form.actions[0]:
            raise ValueError("expected one Keycloak login form")
        action = form.actions[0]
        if urlsplit(action)[:3] != urlsplit(self.issuer + "/login-actions/authenticate")[:3]:
            raise ValueError("unexpected Keycloak login action")
        headers, _ = self.request(action, {"username": "fixture-user", "password": password}, status=302, browser=True)
        callback = urlsplit(headers["Location"])
        if callback[:3] != urlsplit(redirect)[:3] or callback.fragment:
            raise ValueError("unexpected authorization redirect")
        parameters = parse_qs(callback.query, strict_parsing=True, max_num_fields=8)
        if parameters.get("state") != [state] or parameters.get("iss") != [self.issuer]:
            raise ValueError("authorization issuer or state mismatch")
        code, = parameters["code"]
        return code

    def authorization_code(self, password):
        redirect = self.origin + "/fixture/callback"
        grant = {"grant_type": "authorization_code", "client_id": realm.HUMAN_CLIENT, "redirect_uri": redirect}
        first = self.login_code(password, redirect, secrets.token_urlsafe(48), secrets.token_urlsafe(48))
        _, denial = self.request(self.tokens, {**grant, "code": first, "code_verifier": secrets.token_urlsafe(48)},
                                 status=400)
        denied = json.loads(denial)
        if denied.get("error") != "invalid_grant" or "pkce" not in denied.get("error_description", "").lower():
            raise ValueError("Keycloak did not refuse the code for its mismatched PKCE verifier")
        nonce, verifier = secrets.token_urlsafe(48), secrets.token_urlsafe(48)
        code = self.login_code(password, redirect, nonce, verifier)
        response = self.document(self.tokens, {**grant, "code": code, "code_verifier": verifier})
        identity = self.verify(response["id_token"], realm.HUMAN_CLIENT)
        if (identity.get("nonce") != nonce or identity["sub"] != realm.HUMAN_ID
                or identity["azp"] != realm.HUMAN_CLIENT or not response.get("refresh_token")):
            raise ValueError("user sign-in did not produce the registered identity, nonce and refresh token")
        return response["access_token"], response["refresh_token"]


def enrolled(provider, token, client_id, external_id):
    claims = provider.verify(token, realm.RESOURCE)
    if (claims.get("typ") != "Bearer" or claims["azp"] != client_id or claims["sub"] != external_id
            or CATALOG_SCOPE not in claims.get("scope", "").split()):
        raise ValueError("IdP access token does not match the enrolled catalog caller")
    return claims


CATALOG_CALL = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"catalog_lookup","arguments":{"protocol":"MCP"}}}'


def exercise(token, mint, client, gateway):
    body = CATALOG_CALL
    status, refused, _ = lab.post(client, gateway, token, body)
    if status != 401 or refused != {"error": "invalid_token"}:
        raise ValueError("catalog accepted the provider credential directly")
    txn = lab.new_txn()
    bound = mint(txn)
    status, reply, receipt = lab.post(client, gateway, bound, body)
    if status != 200 or reply["result"]["content"][0]["text"] != "Model Context Protocol" or not receipt:
        raise ValueError("bound catalog call failed")
    return txn, receipt


def run(archive, *, ten_minute_session=False):
    with tempfile.TemporaryDirectory(prefix="tatarus-keycloak-") as directory, ExitStack() as stack:
        root = Path(directory)
        rig = root / "catalog"
        lab.init(rig)
        command = [sys.executable, "-m", "tatarusgate", "--state", str(rig)]
        backend = start_listener(stack, command + ["backend"])
        gateway = start_listener(stack, command + ["serve", "--backend-port", str(backend)])
        issuer, tls, job_key, poll_key, password = stack.enter_context(realm.start(root, archive))
        provider = Provider(issuer, tls)
        job = provider.client_credentials(job_key)
        job_claims = enrolled(provider, job, realm.JOB_CLIENT, realm.JOB_ID)
        user, refresh = provider.authorization_code(password)
        provider.request(provider.tokens + "/introspect", {"token": user}, status=401)
        grant = EdgeGrant.verify(user, lambda token: enrolled(provider, token, realm.HUMAN_CLIENT, realm.HUMAN_ID))
        public = load_pem_public_key((rig / "audit.pub").read_bytes())
        db = rig / "node/evidence.db"
        signer = load_pem_private_key((rig / "node/audit.key").read_bytes(), None)
        sessions = SessionTrees(db, time.time, anchor_key=signer)
        client = rig / "client"

        def mint_job(txn):
            return lab.issue(client, txn, subject=SERVICE_SUBJECT, expires_at=job_claims["exp"])

        def issue_user(txn, expires):
            return lab.issue(client, txn, subject=lab.SUBJECT, expires_at=expires)

        def mint_user(txn):
            sessions.attach(grant, txn)
            return sessions.mint(grant, txn, issue_user)

        job_txn, _ = exercise(job, mint_job, client, gateway)
        user_txn, head = exercise(user, mint_user, client, gateway)
        results = {job_txn: ("two-legged", SERVICE_SUBJECT), user_txn: ("three-legged", lab.SUBJECT)}
        with evidence.transaction(db) as conn:
            count, actual_head = evidence.verify_snapshot(conn, public)
            if count != 8 or actual_head != head:
                raise ValueError("receipt count or independently observed terminal head differs")
            for txn, (name, subject) in results.items():
                records = [json.loads(row[0]) for row in conn.execute(
                    "SELECT body FROM receipt WHERE json_extract(body, '$.txn')=? ORDER BY seq", (txn,))]
                if [(r["method"], r["reason"]) for r in records] != [
                        ("tools/list", "token_mint"), ("tools/call", "token_mint"), ("tools/call", "allow")]:
                    raise ValueError(f"{name} did not produce both mints and the final decision")
                if any(r["actor"] != ACTOR or r["sub"] != subject for r in records):
                    raise ValueError(f"{name} changed the originating subject or current actor")
        drill = session_drill(rig, gateway, CATALOG_CALL, sessions, grant, user_txn, issue_user,
                              lambda token: provider.introspect(token, poll_key), lambda: provider.logout(refresh),
                              lambda: mint_job(job_txn), public, 10 if ten_minute_session else 1)
        print(json.dumps({"provider": "Keycloak", "version": realm.VERSION, "release_sha256": realm.ARCHIVE_SHA256,
                          "two_legged": "passed", "three_legged": "passed", "grant_receipts": count, **drill}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="official pinned Keycloak tar.gz")
    parser.add_argument("--ten-minute-session", action="store_true", help="observe ten scheduled polling intervals")
    args = parser.parse_args()
    run(args.archive, ten_minute_session=args.ten_minute_session)
