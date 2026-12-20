"""Canonical MCP inputs and the built-in reference tool registry."""

import hashlib
import json
from decimal import Decimal

import rfc8785
from jsonschema import Draft202012Validator

MAX_BODY = 1024 * 1024
MAX_DEPTH = 32
# Every value is one node and every member name is one more, as the kernel
# counts them (`tatarus-canon`, `contracts/jcs/python/canon.py`).
MAX_NODES = 200_000
MAX_NUMBER_SPELLING = 4096
# serde_json writes an arbitrary-precision number as an object with this one
# member. The kernel refuses the name so that no build can read such an object
# as a number; the reference refuses it too, so the profile has one verdict.
RESERVED_MEMBER_NAME = "$serde_json::private::Number"
VERSION = "2025-11-25"
TOOL = {
    "name": "catalog_lookup",
    "description": "Look up a public protocol in the local reference catalog.",
    "inputSchema": {
        "type": "object",
        "properties": {"protocol": {"enum": ["MCP", "A2A"]}},
        "required": ["protocol"],
        "additionalProperties": False,
    },
    "annotations": {"readOnlyHint": True},
}
CATALOG = {"MCP": "Model Context Protocol", "A2A": "Agent2Agent Protocol"}
VALIDATOR = Draft202012Validator(TOOL["inputSchema"])


class Refusal(Exception):
    def __init__(self, status, reason):
        self.status = status
        self.reason = reason
        super().__init__(reason)


def unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        if key == RESERVED_MEMBER_NAME:
            raise ValueError("reserved member name")
        obj[key] = value
    return obj


def _check_node_count(value):
    """Refuse a document of more than MAX_NODES values and member names.

    The body is at most MAX_BODY bytes, so the document is already bounded
    when this runs; the count keeps the reference's verdict the kernel's.
    Whatever is waiting on the stack is a value still to be counted, so the
    walk stops as soon as counted and waiting together pass the limit.
    """
    counted = 0
    waiting = [value]
    while waiting:
        item = waiting.pop()
        counted += 1
        if isinstance(item, dict):
            counted += len(item)
            waiting.extend(item.values())
        elif isinstance(item, list):
            waiting.extend(item)
        if counted + len(waiting) > MAX_NODES:
            raise Refusal(413, "node_limit")


def _parse_int(token):
    if len(token) > MAX_NUMBER_SPELLING:
        raise ValueError("number spelling exceeds the canonical wire profile")
    return int(token)


def _parse_float(token):
    """Apply the wire profile while the sender's decimal spelling is available."""
    if len(token) > MAX_NUMBER_SPELLING:
        raise ValueError("number spelling exceeds the canonical wire profile")
    value = float(token)
    if abs(value) < 2**53:
        return value
    if abs(value) < 1e21 or len(token) > 64:
        raise ValueError("number outside the canonical wire profile")
    # At this magnitude JCS writes an exponent. The two decimal spellings
    # must denote the same value before conversion to binary64 rounded them.
    canonical = rfc8785.dumps(value).decode("ascii")
    if Decimal(token) != Decimal(canonical):
        raise ValueError("lossy numeric spelling")
    return value


def parse(data):
    if len(data) > MAX_BODY:
        raise Refusal(413, "size_limit")
    depth = 0
    in_string = False
    escaped = False
    for byte in data:
        if escaped:
            escaped = False
            continue
        if in_string:
            if byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # closing quote
                in_string = False
            continue
        if byte == 0x22:  # opening quote
            in_string = True
        elif byte in (0x7B, 0x5B):  # { or [
            depth += 1
            if depth > MAX_DEPTH:
                raise Refusal(413, "depth_limit")
        elif byte in (0x7D, 0x5D):  # } or ]
            depth -= 1
    try:
        obj = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=unique,
            parse_int=_parse_int,
            parse_float=_parse_float,
        )
        _check_node_count(obj)
        # Also rejects non-finite values, invalid scalars and non-I-JSON integers.
        rfc8785.dumps(obj)
        return obj
    except (ValueError, RecursionError) as err:
        raise Refusal(400, "invalid_json") from err


def digest(value):
    return hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def descriptor_pin(descriptor):
    """Fingerprint inventory using the pinned Nexus-Symbiote descriptor profile."""
    allowed = {"name", "description", "inputSchema", "annotations", "outputSchema", "title", "_meta"}
    if not isinstance(descriptor, dict) or descriptor.keys() - allowed:
        raise Refusal(403, "invalid_descriptor")
    if not isinstance(descriptor.get("name"), str) or not descriptor["name"]:
        raise Refusal(403, "invalid_descriptor")
    field_types = {"description": str, "title": str, "annotations": dict, "inputSchema": dict,
                   "outputSchema": dict, "_meta": dict}
    for field, kind in field_types.items():
        if descriptor.get(field) is not None and not isinstance(descriptor[field], kind):
            raise Refusal(403, "invalid_descriptor")
    normalized = {field: value for field, value in descriptor.items() if value is not None}
    normalized["description"] = descriptor.get("description", "")
    normalized["annotations"] = descriptor.get("annotations") or {}
    return "sha256:" + digest(normalized)


def admission_pin(descriptor):
    """Validate the live MCP profile before returning the pin to compare."""
    if isinstance(descriptor, dict) and not isinstance(descriptor.get("description", ""), str):
        raise Refusal(403, "invalid_descriptor")
    return descriptor_pin(descriptor)


def check_request_headers(headers):
    """Reject non-ASCII/control header bytes, ambiguous credentials, and ambiguous framing."""
    if getattr(headers, "defects", ()):
        raise Refusal(400, "invalid_header")
    for raw_name, raw_value in headers.items():
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            raise Refusal(400, "invalid_header")
        if not raw_name or not all(0x21 <= ord(ch) <= 0x7E for ch in raw_name):
            raise Refusal(400, "invalid_header")
        if not all(ch == "\t" or 0x20 <= ord(ch) <= 0x7E for ch in raw_value):
            raise Refusal(400, "invalid_header")
    for name in ("Authorization", "Content-Length", "Content-Type", "Mcp-Method",
                 "Mcp-Name", "MCP-Protocol-Version"):
        if len(headers.get_all(name, [])) > 1:
            raise Refusal(400, "ambiguous_header")


def read_rpc(read_request, headers):
    """Read exactly one bounded request after authenticating the caller."""
    if "Origin" in headers:
        raise Refusal(403, "origin_refused")
    if headers.get("MCP-Protocol-Version") != VERSION:
        raise Refusal(400, "protocol_version")
    if headers.get_content_type() != "application/json" or "Transfer-Encoding" in headers:
        raise Refusal(400, "invalid_framing")
    length = headers.get("Content-Length", "")
    if not length.isascii() or not length.isdecimal() or len(length) > 10:
        raise Refusal(400, "invalid_length")
    size = int(length)
    if size > MAX_BODY:
        raise Refusal(413, "size_limit")
    try:
        raw = read_request(size)
    except OSError as err:
        raise Refusal(400, "invalid_length") from err
    if len(raw) != size:
        raise Refusal(400, "invalid_length")
    return rpc(raw, headers)


def rpc(data, headers):
    body = parse(data)
    if not isinstance(body, dict) or body.keys() - {"jsonrpc", "id", "method", "params"}:
        raise Refusal(400, "invalid_rpc")
    if body.get("jsonrpc") != "2.0" or type(body.get("id")) not in (str, int):
        raise Refusal(400, "invalid_rpc")
    method = body.get("method")
    params = body.get("params", {})
    if not isinstance(params, dict) or method not in ("tools/list", "tools/call"):
        raise Refusal(400, "unsupported_method")
    name = params.get("name")
    if headers.get("Mcp-Method", method) != method or headers.get("Mcp-Name", name) != name:
        raise Refusal(400, "method_mismatch")
    if method == "tools/list":
        if params:
            raise Refusal(400, "invalid_params")
    else:
        if name != TOOL["name"]:
            raise Refusal(403, "unregistered_tool")
        if params.keys() != {"name", "arguments"} or not VALIDATOR.is_valid(params["arguments"]):
            raise Refusal(400, "invalid_arguments")
    return body
