"""Contract tests for the JSON schemas in schemas/."""

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS_DIR = ROOT / "schemas"
REASON_RS = ROOT / "crates" / "tatarus-core" / "src" / "reason.rs"

EXPECTED_SCHEMAS = frozenset(
    {
        "agent-manifest.schema.json",
        "delegation-token.schema.json",
        "gateway-request.schema.json",
        "kill-switch-signal.schema.json",
        "policy-rule.schema.json",
        "receipt.schema.json",
        "refusal.schema.json",
        "task-grant.schema.json",
    }
)


def _iter_patterns(node: object):
    if isinstance(node, dict):
        pattern = node.get("pattern")
        if isinstance(pattern, str):
            yield pattern
        for value in node.values():
            yield from _iter_patterns(value)
    elif isinstance(node, list):
        for item in node:
            yield from _iter_patterns(item)


def _camel_to_snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _parse_reason_variants(source: str) -> list[str]:
    match = re.search(r"pub enum Reason\s*\{(.*?)\n\}", source, re.DOTALL)
    if not match:
        raise AssertionError("could not locate `pub enum Reason` in reason.rs")
    body = match.group(1)
    variants: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line or line.startswith("#") or line.startswith("/*") or line.startswith("*"):
            continue
        if line.endswith(","):
            variant = line[:-1].strip()
            if variant.isidentifier():
                variants.append(_camel_to_snake(variant))
    return variants


class SchemaContractTests(unittest.TestCase):
    def test_all_expected_schemas_exist_and_have_metadata(self):
        actual = {p.name for p in SCHEMAS_DIR.glob("*.schema.json")}
        self.assertEqual(actual, EXPECTED_SCHEMAS)

        seen_ids: set[str] = set()
        for filename in sorted(EXPECTED_SCHEMAS):
            path = SCHEMAS_DIR / filename
            with self.subTest(schema=filename):
                doc = json.loads(path.read_text(encoding="utf-8"))
                self.assertIsInstance(doc, dict)
                self.assertEqual(
                    doc.get("$schema"),
                    "https://json-schema.org/draft/2020-12/schema",
                )
                stem = filename.removesuffix(".schema.json")
                expected_id = f"https://tatarusgate.example/schemas/{stem}.json"
                self.assertEqual(doc.get("$id"), expected_id)
                self.assertNotIn(expected_id, seen_ids)
                seen_ids.add(expected_id)
                for pattern in _iter_patterns(doc):
                    re.compile(pattern)

    def test_refusal_reasons_match_rust_enum(self):
        doc = json.loads((SCHEMAS_DIR / "refusal.schema.json").read_text(encoding="utf-8"))
        schema_reasons = doc["properties"]["reason"]["enum"]
        rust_reasons = _parse_reason_variants(REASON_RS.read_text(encoding="utf-8"))
        self.assertEqual(len(schema_reasons), len(set(schema_reasons)))
        self.assertEqual(schema_reasons, rust_reasons)

    def test_grant_and_gateway_use_canonical_identifiers(self):
        grant = json.loads((SCHEMAS_DIR / "task-grant.schema.json").read_text(encoding="utf-8"))
        request = json.loads((SCHEMAS_DIR / "gateway-request.schema.json").read_text(encoding="utf-8"))
        manifest = json.loads((SCHEMAS_DIR / "agent-manifest.schema.json").read_text(encoding="utf-8"))
        for field, prefix in (("txn", "del-"), ("nonce", "apr-")):
            pattern = grant["properties"][field]["pattern"]
            uuid = "01234567-89ab-cdef-0123-456789abcdef"
            self.assertRegex(prefix + uuid, pattern)
            self.assertNotRegex(uuid, pattern)
            self.assertNotRegex(prefix + uuid.upper(), pattern)

        selector, class_selector = grant["$defs"]["GrantSelector"]["oneOf"]
        tool = selector["properties"]["tool"]["properties"]["tool"]
        gateway_tool = request["properties"]["tool_name"]
        for prop in (tool, gateway_tool):
            self.assertEqual((prop["minLength"], prop["maxLength"]), (1, 128))
            self.assertRegex("billing.issue-refund_v2", prop["pattern"])
            self.assertNotRegex("invalid name", prop["pattern"])
        classes = class_selector["properties"]["class"]["enum"]
        action_rs = (REASON_RS.parent / "action.rs").read_text(encoding="utf-8")
        names = re.findall(r'Self::\w+ => "([a-z_]+)"', action_rs.split("impl fmt::Display for ActionClass")[0])
        self.assertEqual(classes, names)

        for prop in (
            grant["$defs"]["SpiffeId"],
            request["properties"]["caller_id"],
            manifest["properties"]["workload_id"],
        ):
            self.assertEqual(prop["maxLength"], 2048)
            self.assertRegex("spiffe://prod.example/ns/agents/sa/recon", prop["pattern"])
            self.assertNotRegex("spiffe://PROD.EXAMPLE/agent", prop["pattern"])
            self.assertRegex("spiffe://prod.example/ns/../agent", prop["not"]["pattern"])
            self.assertNotRegex("spiffe://prod.example/ns/sa.dev", prop["not"]["pattern"])

    def test_task_grant_bounds_match_approval(self):
        grant = json.loads((SCHEMAS_DIR / "task-grant.schema.json").read_text(encoding="utf-8"))
        display = (ROOT / "crates/tatarus-approval/src/display.rs").read_text(encoding="utf-8")
        limit = re.search(r"pub const MAX_DISPLAY_ARGUMENTS: usize = (\d+);", display)
        self.assertIsNotNone(limit)
        props = grant["properties"]
        workflow = next(
            case["properties"]["workflow"] for case in props["issuer"]["oneOf"]
            if "workflow" in case["properties"]
        )
        # Workflow grants must have exactly one source per clause.
        for array in (props["clauses"], workflow["properties"]["sources"]):
            self.assertEqual(array["maxItems"], int(limit.group(1)))
        spend = next(
            case["properties"]["max_minor_units"] for case in grant["$defs"]["GrantBound"]["oneOf"]
            if "max_minor_units" in case.get("properties", {})
        )
        self.assertEqual(spend["properties"]["window_ms"]["minimum"], 1)

    def test_refusal_identifier_constraints(self):
        doc = json.loads((SCHEMAS_DIR / "refusal.schema.json").read_text(encoding="utf-8"))
        props = doc["properties"]

        trace_id = props["trace_id"]
        trace_re = re.compile(trace_id["pattern"])
        self.assertRegex("0123456789abcdef0123456789abcdef", trace_re)
        self.assertNotRegex("0123456789abcdef", trace_re)
        self.assertNotRegex("0123456789abcdef0123456789abcdeG", trace_re)
        self.assertNotRegex("01234567-89ab-cdef-0123-456789abcdef", trace_re)
        self.assertEqual(trace_id.get("not"), {"const": "0" * 32})

        operation_id = props["operation_id"]
        op_re = re.compile(operation_id["pattern"])
        self.assertRegex("op-01234567-89ab-cdef-0123-456789abcdef", op_re)
        self.assertNotRegex("01234567-89ab-cdef-0123-456789abcdef", op_re)
        self.assertNotRegex("op-not-a-uuid", op_re)


if __name__ == "__main__":
    unittest.main()
