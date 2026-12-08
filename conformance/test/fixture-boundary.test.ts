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

test("policy condition fixtures refuse reserved object keys", () => {
  const vectors: { id: string; rule: unknown }[] = JSON.parse(readFileSync(
    new URL("../vectors/policy-rule-rejections.json", import.meta.url), "utf8",
  ));
  assert.ok(vectors.length > 0);
  for (const { id, rule } of vectors) {
    assert.throws(() => decodeCall(callWithRule(rule)), {
      name: FixtureError.name,
      message: /^rules\[0\]\.when contains /,
    }, id);
  }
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
