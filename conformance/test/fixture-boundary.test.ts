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
