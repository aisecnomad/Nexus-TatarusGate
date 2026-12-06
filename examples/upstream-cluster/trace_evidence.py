"""Check the W3C parent and child against the Collector's exported spans."""

import argparse
import json
import re
from pathlib import Path

from fixture import TRACE_HEADER_MARKER


SPAN = re.compile(r"(?m)^Span #[0-9]+$")
FIELD = re.compile(r"(?m)^ +(?P<name>Trace ID|Parent ID|ID|Kind) +: (?P<value>[A-Za-z0-9]+)$")


class SpansPending(ValueError):
    """The Collector has yet to receive both spans."""


def verify_span_chain(expected, collector_log):
    if TRACE_HEADER_MARKER in collector_log:
        raise ValueError("a synthetic request header value was exported in the trace")

    server_spans = set()
    outbound_parents = set()
    for block in SPAN.split(collector_log)[1:]:
        span = {field["name"]: field["value"] for field in FIELD.finditer(block)}
        if span.get("Trace ID") != expected["trace_id"]:
            continue
        if (
            span.get("Kind") == "Server"
            and span.get("Parent ID") == expected["ingress_parent_id"]
            and "-> tatarus.enforcement_mode: Str(gateway)" in block
            and "-> http.response.status_code: Int(200)" in block
        ):
            server_id = span.get("ID", "")
            if re.fullmatch(r"[0-9a-f]{16}", server_id) and server_id != "0" * 16:
                server_spans.add(server_id)
        if span.get("Kind") == "Client" and span.get("ID") == expected["outbound_span_id"]:
            outbound_parents.add(span.get("Parent ID"))

    chain = server_spans & outbound_parents
    if not chain:
        raise SpansPending("Collector has yet to export the expected gateway span chain")
    if len(chain) > 1:
        raise ValueError("Collector returned more than one matching gateway span chain")
    return {**expected, "gateway_server_span_id": chain.pop(), "synthetic_header_omitted": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checks", type=Path)
    parser.add_argument("collector_log", type=Path)
    args = parser.parse_args()
    try:
        expected = json.loads(args.checks.read_text(encoding="utf-8"))["trace"]
        evidence = verify_span_chain(expected, args.collector_log.read_text(encoding="utf-8"))
    except SpansPending as exc:
        parser.exit(2, f"{exc}\n")
    except (KeyError, OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(evidence))
