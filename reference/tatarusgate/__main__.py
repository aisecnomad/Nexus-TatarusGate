import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from opentelemetry.sdk.trace.export import ConsoleSpanExporter

from . import evidence, lab, shadow
from .backend import CatalogServer
from .gateway import Server
from .identity import is_canonical_txn
from .protocol import MAX_BODY, Refusal
from .tracing import Tracing

DEMO_TXN = "del-99481a0c-3e12-4b77-88c1-0029a8f71c44"


def transaction_argument(value: str) -> str:
    if not is_canonical_txn(value):
        raise argparse.ArgumentTypeError("expected del- followed by a canonical lowercase UUID")
    return value


def main():
    parser = argparse.ArgumentParser(description="Nexus TatarusGate read-only reference node")
    parser.add_argument("--state", type=Path, default=Path(".state"))
    cmd = parser.add_subparsers(dest="command", required=True)
    cmd.add_parser("init")
    backend = cmd.add_parser("backend")
    backend.add_argument("--port", type=int, default=9444)
    serve = cmd.add_parser("serve")
    serve.add_argument("--backend-port", type=int, default=9444)
    serve.add_argument("--port", type=int, default=9443)
    serve.add_argument("--record-policy-inputs", action="store_true",
                       help="include scopes and the Cedar outcome in local decision receipts for shadow replay")
    for service in (serve, backend):
        service.add_argument("--trace-json", action="store_true",
                             help="write OpenTelemetry spans as JSON lines to standard error")
    call = cmd.add_parser("call")
    call.add_argument("--port", type=int, default=9443)
    call.add_argument("--txn", type=transaction_argument, default=DEMO_TXN)
    call.add_argument("--protocol", choices=["MCP", "A2A"], default="MCP")
    call.add_argument("--list", action="store_true")
    cmd.add_parser("revoke").add_argument("txn", type=transaction_argument)
    for name in ("export", "verify", "policy-shadow"):
        receipts = cmd.add_parser(name)
        if name == "policy-shadow":
            receipts.add_argument("candidate", type=Path, help="two-reviewer signed candidate route envelope")
        else:
            receipts.add_argument(
                "--allow-unanchored",
                action="store_true",
                help="skip external head.anchor.json verification (explicit opt-in; fails closed by default)",
            )
        receipts.add_argument("--public-key", type=Path, help="trusted Ed25519 audit public key")
        receipts.add_argument("--head", required=name == "policy-shadow",
                              help="independently retained terminal digest; required for export unless --allow-unanchored")
    args = parser.parse_args()
    root = args.state
    node = root / "node"
    os.umask(0o077)
    if args.command == "init":
        lab.init(root)
    elif args.command in ("serve", "backend"):
        exporter = (ConsoleSpanExporter(out=sys.stderr, formatter=lambda span: span.to_json(indent=None) + "\n")
                    if args.trace_json else None)
        gateway = args.command == "serve"
        tracing = Tracing("tatarusgate.gateway" if gateway else "tatarusgate.catalog", exporter)
        try:
            service = (Server(node, args.port, args.backend_port, tracing=tracing,
                              record_policy_inputs=args.record_policy_inputs) if gateway
                       else CatalogServer(root / "backend", args.port, tracing=tracing))
            with service as server:
                print(f"TatarusGate reference listening on 127.0.0.1:{server.server_port}", flush=True)
                server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            tracing.provider.shutdown()
    elif args.command == "call":
        client = root / "client"
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        if not args.list:
            body.update(method="tools/call", params={"name": "catalog_lookup",
                                                    "arguments": {"protocol": args.protocol}})
        status, response, receipt = lab.post(client, args.port, lab.issue(client, args.txn),
                                             json.dumps(body).encode())
        print(json.dumps({"status": status, "response": response, "receipt": receipt}))
        return int(status != 200)
    elif args.command == "revoke":
        key = serialization.load_pem_private_key((node / "audit.key").read_bytes(), None)
        anchor = node / evidence.ANCHOR_FILENAME
        with evidence.transaction(node / "evidence.db", write=True) as conn:
            conn.execute("INSERT OR IGNORE INTO revoked VALUES (?)", (args.txn,))
            receipt = evidence.append(conn, key, {"reason": "local_revocation", "txn": args.txn})
        evidence.sync_anchor(node / "evidence.db", key, anchor_path=anchor)
        print(receipt)
    elif args.command in ("export", "verify", "policy-shadow"):
        try:
            key = serialization.load_pem_public_key((args.public_key or root / "audit.pub").read_bytes())
            if not isinstance(key, Ed25519PublicKey):
                raise ValueError("expected an Ed25519 audit key")
            anchor_arg = None if getattr(args, "allow_unanchored", False) else (node / evidence.ANCHOR_FILENAME)
            if args.command == "export":
                if args.head is None and not args.allow_unanchored:
                    raise ValueError("export requires --head, an out-of-band receipt head")
                evidence.export_verified(
                    node / "evidence.db",
                    key,
                    sys.stdout.buffer,
                    expected_head=args.head,
                    anchor_path=anchor_arg,
                    allow_unanchored=args.allow_unanchored and args.head is None,
                )
                return 0
            if args.command == "policy-shadow":
                with args.candidate.open("rb") as source:
                    shadow.write_report(root, source.read(MAX_BODY + 1), key, args.head, sys.stdout)
                return 0
            count, head = evidence.verify(node / "evidence.db", key, anchor_path=anchor_arg)
        except shadow.ShadowError as error:
            print(f"Policy shadow failed. {error}.", file=sys.stderr)
            return 1
        except (InvalidSignature, UnsupportedAlgorithm, Refusal, ValueError, TypeError, KeyError,
                OSError, sqlite3.Error):
            if args.command == "policy-shadow":
                print("Policy shadow failed. Check the signed route envelopes, receipt database and audit key.",
                      file=sys.stderr)
                return 1
            print(f"Receipt {args.command} failed. Check the audit key, database and expected head.", file=sys.stderr)
            return 1
        print(json.dumps({"count": count, "head": head}))
        return int(args.head is not None and args.head != head)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
