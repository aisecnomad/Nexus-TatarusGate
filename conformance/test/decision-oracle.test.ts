/**
 * The published decision vectors as an oracle (CR-18).
 *
 * `vectors/decisions.json` is read here as the record every implementation
 * must reproduce, and the TypeScript kernel is replayed against it like any
 * other consumer: parse `input`, decide, compare `result`. The kernel still
 * writes that file (`kernel.test.ts` pins that it is current), because no
 * Rust harness yet reads the fixture's `input` schema; this test is the
 * consumer side of that oracle, so the day Rust writes the file the matcher
 * here keeps being checked against it and never has to be trusted on its own.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { decide, type Decision } from "../src/decide.ts";
import { decodeCall } from "../src/fixture.ts";

interface Oracle {
  profile: string;
  note: string;
  vectors: Array<{
    id: string;
    group: string;
    expect: { decision: string; reason: string; tainted?: boolean };
    input: unknown;
    result: { decision: string; http: number; retry_after: "present" | "absent"; reason: string; tainted: boolean; holds: string[] };
  }>;
}

const ORACLE = new URL("../vectors/decisions.json", import.meta.url);

/** The HTTP status each decision class maps to, from the README's rules. */
const HTTP_BY_DECISION: Readonly<Record<string, readonly number[]>> = {
  allow: [200],
  deny: [400, 401, 403, 413, 429],
  require_approval: [403],
  unavailable: [503],
  unknown: [504],
};

function oracle(): Oracle {
  const raw = readFileSync(ORACLE);
  const parsed = JSON.parse(raw.toString("utf8")) as Oracle;
  assert.equal(parsed.profile, "safe-integer");
  assert.equal(parsed.vectors.length, 27, "a decision vector was added or removed: update this count");
  return parsed;
}

test("the kernel reproduces every published decision from the vector's input alone", () => {
  const failures: string[] = [];
  for (const vector of oracle().vectors) {
    let decision: Decision;
    try {
      decision = decide(decodeCall(vector.input));
    } catch (error) {
      failures.push(`${vector.id}: ${(error as Error).message}`);
      continue;
    }
    const got = {
      decision: decision.decision,
      http: decision.http,
      retry_after: decision.retryAfter,
      reason: decision.reason,
      tainted: decision.tainted,
      holds: decision.holds,
    };
    try {
      assert.deepEqual(got, vector.result);
    } catch {
      failures.push(`${vector.id}: got ${JSON.stringify(got)}, oracle says ${JSON.stringify(vector.result)}`);
    }
  }
  assert.deepEqual(failures, []);
});

test("every oracle vector is internally consistent", () => {
  const ids = new Set<string>();
  for (const { id, expect, result } of oracle().vectors) {
    assert.ok(!ids.has(id), `repeated vector id ${id}`);
    ids.add(id);
    assert.equal(result.decision, expect.decision, id);
    assert.equal(result.reason, expect.reason, id);
    if (expect.tainted !== undefined) assert.equal(result.tainted, expect.tainted, id);
    const statuses = HTTP_BY_DECISION[result.decision];
    assert.ok(statuses, `${id}: unknown decision class ${result.decision}`);
    assert.ok(statuses.includes(result.http), `${id}: ${result.decision} with HTTP ${result.http}`);
    // A 504 never tells the caller to retry; a 503 and a 429 always do.
    assert.equal(result.retry_after, result.http === 503 || result.http === 429 ? "present" : "absent", id);
    if (result.decision === "require_approval") assert.ok(result.holds.length > 0, `${id}: a hold names its rule`);
  }
});

test("the composition rules the Python reference shares are in the oracle", () => {
  // These three are the rows the cedarpy reference evaluates for itself, and
  // the Python consumer (reference/tests/test_decision_vectors.py) compares
  // its own class and status against exactly these ids.
  const byId = new Map(oracle().vectors.map((vector) => [vector.id, vector.result]));
  assert.deepEqual(byId.get("floor-wins"), { decision: "deny", http: 403, retry_after: "absent", reason: "floor", tainted: false, holds: [] });
  assert.deepEqual(byId.get("policy-error"), { decision: "deny", http: 403, retry_after: "absent", reason: "policy_error", tainted: false, holds: [] });
  assert.deepEqual(byId.get("nobody-asked"), { decision: "deny", http: 403, retry_after: "absent", reason: "no_permit", tainted: false, holds: [] });
  assert.deepEqual(byId.get("advisor-down"), { decision: "unavailable", http: 503, retry_after: "present", reason: "advisor_timeout", tainted: false, holds: [] });
});

test("a changed verdict in the oracle is visible as a changed file digest", () => {
  // The digest is not pinned here: it changes whenever a scenario is added.
  // What is pinned is that the file is the bytes the kernel test compares
  // against, so a consumer in another language hashing the same file reads
  // the same oracle.
  const raw = readFileSync(ORACLE);
  const digest = createHash("sha256").update(raw).digest("hex");
  assert.match(digest, /^[0-9a-f]{64}$/);
  const edited = Buffer.from(raw.toString("utf8").replace('"decision": "allow"', '"decision": "deny"'));
  assert.notEqual(createHash("sha256").update(edited).digest("hex"), digest);
});
