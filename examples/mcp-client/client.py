"""List and call tools through TatarusGate with the official MCP Python client.

The README quick start runs this against stock Envoy, the gateway, the Token
Service and the pilot tool server on loopback. It takes what any agent needs:
a workload certificate, a delegation token bound to it and the gateway's
SPIFFE ID.

    python client.py --inputs DIR --url https://127.0.0.1:PORT/mcp \
        --gateway-id spiffe://... --mode auto

DIR holds ca.pem, agent.pem, agent.key and token.
"""

import argparse
import asyncio
import ssl
from pathlib import Path

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError


def tls_context(inputs: Path, gateway_id: str) -> ssl.SSLContext:
    """Mutual TLS that accepts one peer: the gateway with `gateway_id`."""

    class GatewayOnly(ssl.SSLObject):
        def do_handshake(self):
            super().do_handshake()
            names = self.getpeercert().get("subjectAltName", ())
            if [value for kind, value in names if kind == "URI"] != [gateway_id]:
                raise ssl.SSLCertVerificationError("unexpected gateway identity")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(inputs / "ca.pem")
    context.load_cert_chain(inputs / "agent.pem", inputs / "agent.key")
    # A SPIFFE certificate names a workload by URI, not by host name, so the
    # name is checked above, on every handshake, instead.
    context.check_hostname = False
    context.sslobject_class = GatewayOnly
    return context


async def run(arguments: argparse.Namespace) -> None:
    # A TLS context has no effect on an HTTP URL. Check with the transport's
    # parser before reading any credentials.
    url = httpx2.URL(arguments.url)
    if url.scheme != "https" or not url.host:
        raise SystemExit("--url must be an absolute HTTPS URL")
    token = (arguments.inputs / "token").read_text().strip()
    async with httpx2.AsyncClient(
        verify=tls_context(arguments.inputs, arguments.gateway_id),
        # Connect to Envoy at --url. The HTTP/2 authority must name the
        # enrolled pilot resource, https://records.internal/mcp.
        headers={"authorization": f"Bearer {token}", "host": "records.internal"},
        http2=True,
        timeout=20,
        trust_env=False,
    ) as http_client:
        transport = streamable_http_client(arguments.url, http_client=http_client)
        async with Client(transport, mode=arguments.mode, read_timeout_seconds=20) as client:
            print("protocol:", client.session.protocol_version)
            listed = await client.list_tools()
            print("tools:", ", ".join(sorted(tool.name for tool in listed.tools)))

            read = await client.call_tool("get_record", {"record_id": "inv-2026-001"})
            if read.is_error:
                raise SystemExit("the read failed")
            print("get_record inv-2026-001:", read.structured_content["body"])

            missing = await client.call_tool("get_record", {"record_id": "inv-2026-999"})
            print("get_record inv-2026-999:", "tool error" if missing.is_error else "answered")

            # A write with no approved task is listed but refused.
            try:
                await client.call_tool(
                    "annotate_record",
                    {"record_id": "inv-2026-001", "note": "Unapproved", "idempotency_key": "quick-start"},
                )
            except MCPError as refusal:
                print("annotate_record: refused:", refusal)
            else:
                raise SystemExit("an unapproved write went through")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--url", required=True)
    parser.add_argument("--gateway-id", required=True)
    parser.add_argument("--mode", default="auto", choices=["auto", "legacy", "2026-07-28"])
    asyncio.run(run(parser.parse_args()))


if __name__ == "__main__":
    main()
