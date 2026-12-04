import assert from "node:assert/strict";
import test from "node:test";
import { decodeCall, FixtureError } from "../src/fixture.ts";
import { evaluatePolicy } from "../src/policy.ts";
import { decisionVectors } from "../src/scenarios.ts";

function conditionFixture(attributes: Record<string, { eq: number }>) {
  const input = decisionVectors()[0]?.input;
  assert.ok(input && typeof input === "object" && !Array.isArray(input));
  return {
    ...input,
    rules: [{ id: "condition", layer: "team", effect: "permit", when: attributes }],
  };
}

test("policy condition fixtures refuse reserved object keys", () => {
  for (const key of ["__proto__", "constructor", "prototype"]) {
    assert.throws(() => decodeCall(conditionFixture({ [key]: { eq: 1 } })), FixtureError);
  }
});

test("the fixture decoder preserves a validated condition in a null-prototype map", () => {
  const fixture = decodeCall(conditionFixture({ amount: { eq: 1 } }));
  const conditions = fixture.rules[0]?.when;
  assert.ok(conditions);
  assert.equal(Object.getPrototypeOf(conditions), null);
  assert.deepEqual(Object.entries(conditions), [["amount", { eq: 1 }]]);
});

test("inherited attributes cannot satisfy a permit", () => {
  const rules = [{
    id: "condition", layer: "team", effect: "permit", when: { amount: { eq: 1 } },
  }] as const;
  const target = { tool: "lookup", action_class: "internal_record" };
  assert.equal(evaluatePolicy({ ...target, attributes: { amount: 1 } }, [...rules]).kind, "allow");
  const decision = evaluatePolicy({ ...target, attributes: Object.create({ amount: 1 }) }, [...rules]);
  assert.equal(decision.kind, "deny");
  if (decision.kind === "deny") assert.equal(decision.reason, "no_permit");
});
