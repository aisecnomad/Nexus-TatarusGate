import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { decodeCall, FixtureError } from "../src/fixture.ts";
import { evaluatePolicy } from "../src/policy.ts";
import { decisionVectors } from "../src/scenarios.ts";

function callWithRule(rule: unknown) {
  const input = decisionVectors()[0]?.input;
  assert.ok(input && typeof input === "object" && !Array.isArray(input));
  return { ...input, rules: [rule] };
}

// Where the decoder must say it found the reserved key, by the vector's id
// prefix: on the rule itself, directly under `when`, or inside one clause.
const REJECTION_SITES: Readonly<Record<string, string>> = {
  rule: "rules[0]",
  condition: "rules[0].when",
  clause: "rules[0].when.amount",
};
const RESERVED_KEYS: Readonly<Record<string, string>> = {
  "prototype-setter": "__proto__",
  constructor: "constructor",
  prototype: "prototype",
};

test("policy rule fixtures refuse reserved object keys at every level of a rule", () => {
  const vectors: { id: string; rule: unknown }[] = JSON.parse(readFileSync(
    new URL("../vectors/policy-rule-rejections.json", import.meta.url), "utf8",
  ));
  const seen = new Set<string>();
  for (const { id, rule } of vectors) {
    const match = /^(rule|condition|clause)-rejects-(prototype-setter|constructor|prototype)$/.exec(id);
    assert.ok(match, `unexpected vector id ${id}`);
    assert.ok(!seen.has(id), `repeated vector id ${id}`);
    seen.add(id);
    const [, site, key] = match;
    assert.throws(() => decodeCall(callWithRule(rule)), {
      name: FixtureError.name,
      message: `${REJECTION_SITES[site!]} contains ${RESERVED_KEYS[key!]}`,
    }, id);
  }
  // Three reserved keys at each of three places: a vector that goes missing
  // must not leave the loop passing on what is left.
  assert.equal(seen.size, Object.keys(REJECTION_SITES).length * Object.keys(RESERVED_KEYS).length);
});

test("a reserved key in a rule is an own property of the parsed vector, not a prototype", () => {
  // JSON.parse makes `__proto__` an own key. If a later change built these
  // vectors from object literals, `__proto__` would set the prototype and the
  // decoder would be handed a rule with no such key: the vectors would pass
  // without testing anything.
  const vectors: { id: string; rule: Record<string, unknown> }[] = JSON.parse(readFileSync(
    new URL("../vectors/policy-rule-rejections.json", import.meta.url), "utf8",
  ));
  const rule = vectors.find(({ id }) => id === "rule-rejects-prototype-setter")?.rule;
  assert.ok(rule);
  assert.ok(Object.hasOwn(rule, "__proto__"));
  assert.equal(Object.getPrototypeOf(rule), Object.prototype);
});

test("the fixture decoder preserves a validated condition in a null-prototype map", () => {
  const fixture = decodeCall(callWithRule({
    id: "condition", layer: "team", effect: "permit", tool: "lookup", when: { amount: { eq: 1 } },
  }));
  const conditions = fixture.rules[0]?.when;
  assert.ok(conditions);
  assert.equal(Object.getPrototypeOf(conditions), null);
  assert.deepEqual(Object.entries(conditions), [["amount", { eq: 1 }]]);
});

test("inherited attributes cannot satisfy a permit", () => {
  const rules = [{
    id: "condition", layer: "team", effect: "permit", tool: "lookup", when: { amount: { eq: 1 } },
  }] as const;
  const target = { tool: "lookup", action_class: "internal_record" };
  assert.equal(evaluatePolicy({ ...target, attributes: { amount: 1 } }, [...rules]).kind, "allow");
  const decision = evaluatePolicy({ ...target, attributes: Object.create({ amount: 1 }) }, [...rules]);
  assert.equal(decision.kind, "deny");
  if (decision.kind === "deny") assert.equal(decision.reason, "no_permit");
});

test("unscoped permit rules are rejected by decodeCall and evaluatePolicy", () => {
  assert.throws(() => decodeCall(callWithRule({
    id: "unscoped", layer: "team", effect: "permit",
  })), {
    name: FixtureError.name,
    message: /unscoped permit/,
  });
  assert.throws(() => decodeCall(callWithRule({
    id: "unscoped-when", layer: "team", effect: "permit", when: { amount: { eq: 1 } },
  })), {
    name: FixtureError.name,
    message: /unscoped permit/,
  });
  const direct = evaluatePolicy(
    { tool: "lookup", action_class: "internal_record", attributes: {} },
    [{ id: "unscoped", layer: "team", effect: "permit" }],
  );
  assert.deepEqual(direct, { kind: "deny", reason: "policy_error", ruleId: undefined, http: 403 });
});

test("fixture decoder rejects lone surrogates and prototype keys in arguments without stripping __proto__", () => {
  const input = decisionVectors()[0]?.input;
  assert.ok(input && typeof input === "object" && !Array.isArray(input));
  assert.throws(() => decodeCall({ ...input, arguments: { note: "\ud800" } }), FixtureError);
  assert.throws(() => decodeCall({ ...input, arguments: { ["\udc00"]: 1 } }), FixtureError);
  const protoArgs = JSON.parse('{"__proto__":1}');
  assert.throws(() => decodeCall({ ...input, arguments: protoArgs }), FixtureError);
});

test("fixture decoder enforces when-clause property bounds (1..=32) matching policy-rule.schema.json", () => {
  assert.throws(() => decodeCall(callWithRule({
    id: "empty-when", layer: "team", effect: "forbid", action_class: "write", when: {},
  })), { name: FixtureError.name, message: /rules\[0\]\.when/ });

  const tooMany: Record<string, { eq: number }> = Object.create(null);
  for (let i = 0; i < 33; i++) {
    tooMany[`k${i}`] = { eq: i };
  }
  assert.throws(() => decodeCall(callWithRule({
    id: "too-many-when", layer: "team", effect: "forbid", action_class: "write", when: tooMany,
  })), { name: FixtureError.name, message: /rules\[0\]\.when/ });
});

test("negative zero and non-canonical arguments/timestamps are rejected fail-closed with a sealed receipt (D5-01)", async () => {
  const { decide } = await import("../src/decide.ts");
  const { verifyChain } = await import("../src/receipt.ts");
  const base = decisionVectors()[0]?.input;
  assert.ok(base && typeof base === "object" && !Array.isArray(base));

  // Negative: -0 in integer fields and arguments is refused by decodeCall.
  assert.throws(() => decodeCall({ ...base, seq: -0 }), FixtureError);
  assert.throws(() => decodeCall({ ...base, arguments: { amount: -0 } }), FixtureError);

  // Negative: direct decide() with -0/float arguments or NaN now/seq returns 400 malformed with a valid sealed receipt.
  const validCall = decodeCall(base);
  for (const bad of [
    { ...validCall, arguments: { amount: -0 } },
    { ...validCall, arguments: { amount: 1.5 } },
    { ...validCall, now: Number.NaN },
    { ...validCall, seq: -0 },
  ]) {
    const out = decide(bad);
    assert.equal(out.decision, "deny");
    assert.equal(out.http, 400);
    assert.equal(out.reason, "malformed");
    assert.deepEqual(verifyChain([out.receipt]), { ok: true });
  }
});

test("approvalSubjectV2ToJson and delegation exchange enforce strict field and canonical scope invariants (D5-06, D5-08)", async () => {
  const { approvalSubjectV2ToJson } = await import("../src/approval.ts");
  const { exchange } = await import("../src/delegation.ts");
  const { exchangeInput } = await import("../src/scenarios.ts");

  const validV2 = {
    schema: "tatarusgate/approval-subject/v2" as const,
    backend: "ledger",
    tool: "transfer_funds",
    tool_pin: `sha256:${"1".repeat(64)}`,
    arguments: { amount_minor: 100 },
    idempotency_key: "idem-1",
    target: "https://mcp.eval.example/ledger",
    sub: "usr_1111111111111111",
    actor_chain: ["spiffe://eval.example/ns/finance/sa/reconciler"],
    txn: "del-abababab-abab-4bab-8bab-abababababab",
    policy_version: "floor:v1",
    holding_rules: ["finance::wire"],
    scopes: ["ledger:transfer"],
    ticket_nonce: "nonce-1",
    expires_at_ms: 1_800_000_900_000,
    preview: { mode: "not_supported" as const },
  };
  assert.equal(approvalSubjectV2ToJson(validV2).backend, "ledger");
  assert.throws(() => approvalSubjectV2ToJson({ ...validV2, backend: "INVALID" }));
  assert.throws(() => approvalSubjectV2ToJson({ ...validV2, txn: "not-a-txn" }));
  assert.throws(() => approvalSubjectV2ToJson({ ...validV2, actor_chain: ["not-spiffe"] }));
  assert.throws(() => approvalSubjectV2ToJson({ ...validV2, idempotency_key: "" }));
  assert.throws(() =>
    approvalSubjectV2ToJson({
      ...validV2,
      preview: { mode: "unknown" } as unknown as typeof validV2.preview,
    }),
  );

  // Delegation exchange rejects empty/whitespace scopes and deduplicates + sorts scopes.
  const emptyScopes = exchange(exchangeInput({ requestedScopes: [] }));
  assert.equal(emptyScopes.ok, false);
  const whitespaceScope = exchange(exchangeInput({ requestedScopes: ["ledger:read ledger:write"] }));
  assert.equal(whitespaceScope.ok, false);

  const multiInput = exchangeInput({ requestedScopes: ["ledger:read", "ledger:read"] });
  const multiResult = exchange(multiInput);
  assert.equal(multiResult.ok, true);
  if (multiResult.ok) {
    assert.equal(multiResult.token.scope, "ledger:read");
  }
});
