"""Drive RC-2 calls and RC-3 exchanges. Print redacted claims only.

Tokens stay in this process. The caller keeps the printed claims and never
the bearer credentials.
"""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import ssl
import sys
import time

import importlib.util

_SMOKE = Path(__file__).resolve().with_name("read_smoke.py")
_SPEC = importlib.util.spec_from_file_location("read_smoke", _SMOKE)
read_smoke = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(read_smoke)


AGENT = read_smoke  # peer checks reuse the smoke client's TLS helper.


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def claims_of(token):
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("token is not a JWT")
    padded = parts[1] + "=" * (-len(parts[1]) % 4)
    payload = json.loads(base64.urlsafe_b64decode(padded))
    cnf = payload.get("cnf") or {}
    thumb = cnf.get("x5t#S256")
    if not isinstance(thumb, str):
        raise ValueError("token has no sender constraint")
    digest = base64.urlsafe_b64decode(thumb + "=" * (-len(thumb) % 4)).hex()
    scope = payload.get("scope")
    if isinstance(scope, str):
        scopes = scope.split()
    elif isinstance(scope, list):
        scopes = scope
    else:
        raise ValueError("token scope is missing")
    return {
        "jti": payload["jti"],
        "aud": payload["aud"],
        "scope": scopes,
        "iat": payload["iat"],
        "exp": payload["exp"],
        "cnf_sha256": digest,
        "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
    }


def cert_digest(identity):
    der = ssl.PEM_cert_to_DER_cert((identity / "tls.crt").read_text())
    return hashlib.sha256(der).hexdigest()


def mint_root(args, edge, agent):
    thumb = hashlib.sha256(ssl.PEM_cert_to_DER_cert((agent / "tls.crt").read_text())).hexdigest()
    body = {
        "client_id": "edge-web",
        "sub": "spiffe://drill.example/ns/finance/sa/scheduler",
        "session_ends_at": time.time_ns() // 1_000_000 + 900_000,
        "entry_agent": "refund-agent",
        "audience": "refund-agent",
        "agent_pod_uid": args.pod_uid,
        "agent_cnf": {"x5t_s256": thumb},
        "scope": ["a2a:invoke"],
        "requested_hops": 2,
    }
    status, response = read_smoke.request(
        args.token_host, args.token_port, edge, read_smoke.TOKEN_SERVICE, "/v1/token/root", body
    )
    token = response.get("access_token") if isinstance(response, dict) else None
    if status != 200 or not isinstance(token, str):
        raise SystemExit("root token request failed")
    return token


def token_exchange(args, identity, token, audience, scope, tool=None):
    body = {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": token,
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "audience": audience,
        "scope": scope,
    }
    if tool is not None:
        body["tool"] = tool
    status, response = read_smoke.request(
        args.token_host,
        args.token_port,
        identity,
        read_smoke.TOKEN_SERVICE,
        "/v1/token/exchange",
        body,
    )
    issued = response.get("access_token") if isinstance(response, dict) else None
    reason = response.get("reason") if isinstance(response, dict) else None
    return status, issued if isinstance(issued, str) else None, reason


def renew(args, identity, token, audience):
    status, response = read_smoke.request(
        args.token_host,
        args.token_port,
        identity,
        read_smoke.TOKEN_SERVICE,
        "/v1/token/renew",
        {"subject_token": token, "audience": audience},
    )
    issued = response.get("access_token") if isinstance(response, dict) else None
    reason = response.get("reason") if isinstance(response, dict) else None
    return status, issued if isinstance(issued, str) else None, reason


def refused(status, issued, reason):
    """A negative control counts only as an explicit refusal with no mint."""
    if issued is not None or status != 403 or not isinstance(reason, str) or not reason:
        raise SystemExit("negative control was inconclusive")
    return {"attempts": 1, "accepted": 0, "status": status, "reason": reason}


def call_tool(args, agent, token, tool, argument):
    target = (args.gateway_host, args.gateway_port, agent, read_smoke.GATEWAY, "/mcp")
    headers = {
        "authorization": "Bearer " + token,
        "accept": "application/json, text/event-stream",
        "host": "records.internal",
    }
    session = read_smoke.open_session(args, agent, headers)
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": {argument: args.record}},
    }
    status, raw, _ = exchange(*target, request, session)
    try:
        response = json.loads(raw, object_pairs_hook=read_smoke.unique_members)
    except ValueError:
        response = {}
    reason = None
    if isinstance(response, dict):
        error = response.get("error")
        if isinstance(error, dict) and isinstance(error.get("data"), dict):
            reason = error["data"].get("reason")
    return {"gateway_status": status, "reason": reason, "accepted": status == 200 and "result" in response}


def observe_chain(args, edge, agent):
    root = mint_root(args, edge, agent)
    parent = claims_of(root)
    status, child, _reason = token_exchange(
        args, agent, root, "records-connector", ["records:read"], "get_record"
    )
    if status != 200 or child is None:
        raise SystemExit("exchange for the read was refused")
    granted = claims_of(child)
    refusals = {}
    attempts = {
        "extra_audience": token_exchange(args, agent, root, "missing-backend", ["records:read"], "get_record"),
        "wider_scope": token_exchange(args, agent, root, "records-connector", ["records:write"], "get_record"),
        "wrong_key": token_exchange(args, edge, root, "records-connector", ["records:read"], "get_record"),
    }
    renew_status, renewed, renew_reason = renew(args, agent, child, "records-connector")
    # A successful renewal is not a later-expiry refusal. The renew API cannot
    # request an expiry, so this control stays inconclusive unless the service
    # explicitly refuses and issues no token.
    refusals["later_expiry"] = refused(renew_status, renewed, renew_reason)
    for name, (code, issued, reason) in attempts.items():
        refusals[name] = refused(code, issued, reason)
    caller = cert_digest(agent)
    return {
        "parent": parent,
        "child": granted,
        "caller_key_sha256": caller,
        "checks": refusals,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--secrets", type=Path, required=True)
    parser.add_argument("--token-host", required=True)
    parser.add_argument("--gateway-host", required=True)
    parser.add_argument("--token-port", type=int, default=8443)
    parser.add_argument("--gateway-port", type=int, default=8443)
    parser.add_argument("--pod-uid", required=True)
    parser.add_argument("--record", default="sample-1")
    parser.add_argument("--tool", default="get_record")
    parser.add_argument("--argument", default="record_id")
    parser.add_argument("--observe", choices=("call", "chain"), required=True)
    args = parser.parse_args()
    args.report_transaction = False
    args.expect_annotation_refusal = False
    edge, agent = args.secrets / "edge", args.secrets / "agent"
    if args.observe == "chain":
        json.dump(observe_chain(args, edge, agent), sys.stdout, sort_keys=True)
        sys.stdout.write("\n")
        return
    token = mint_root(args, edge, agent)
    json.dump(call_tool(args, agent, token, args.tool, args.argument), sys.stdout, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
