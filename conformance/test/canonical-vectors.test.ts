/**
 * Replays the canonicalisation vectors Rust wrote (CR-18). The Rust reader in
 * `crates/tatarus-canon` is the oracle; this runner consumes
 * `tests/fixtures/conformance/canonical/vectors.json` and must agree with it
 * on every document: the same refusal, or the same canonical bytes.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  CanonicalError,
  DEFAULT_LIMITS,
  canonicalBytes,
  canonicalNumber,
  canonicalize,
  parseStrict,
  sameNumberValue,
  type Json,
  type RefusalKind,
} from "../src/canonical.ts";
import { sha256, toHex } from "../src/sha256.ts";

interface Vector {
  id: string;
  category: string;
  input_hex: string;
  limits: { max_bytes: number; max_depth: number; max_nodes: number };
  accepted: boolean;
  canonical_hex?: string;
  canonical?: string;
  sha256?: string;
  refusal?: RefusalKind;
  note: string;
}

const FIXTURES = new URL("../../tests/fixtures/conformance/canonical/", import.meta.url);
const REFUSAL_KINDS: readonly RefusalKind[] = [
  "too_large", "byte_order_mark", "invalid_utf8", "too_deep", "too_many_nodes",
  "duplicate_key", "number_out_of_range", "syntax", "trailing_data",
];

function fromHex(hex: string): Uint8Array {
  assert.equal(hex.length % 2, 0);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function vectors(): Vector[] {
  const raw = readFileSync(new URL("vectors.json", FIXTURES));
  const manifest = readFileSync(new URL("SHA256SUMS", FIXTURES), "utf8");
  assert.equal(manifest, `${toHex(sha256(new Uint8Array(raw)))}  vectors.json\n`, "SHA256SUMS does not match vectors.json");
  const file = JSON.parse(raw.toString("utf8")) as { about: string; vectors: Vector[] };
  assert.equal(file.vectors.length, 105, "a vector was added or removed: update this count");
  return file.vectors;
}

test("every Rust canonicalisation vector is decided the same way here", () => {
  const seen = new Set<string>();
  const failures: string[] = [];
  for (const vector of vectors()) {
    assert.ok(!seen.has(vector.id), `repeated vector id ${vector.id}`);
    seen.add(vector.id);
    const limits = { maxBytes: vector.limits.max_bytes, maxDepth: vector.limits.max_depth, maxNodes: vector.limits.max_nodes };
    const input = fromHex(vector.input_hex);
    let value: Json | undefined;
    let refusal: RefusalKind | undefined;
    try {
      value = parseStrict(input, limits);
    } catch (error) {
      if (!(error instanceof CanonicalError)) throw error;
      refusal = error.kind;
    }
    if (vector.accepted) {
      assert.ok(vector.canonical_hex && vector.sha256 && vector.canonical !== undefined, `${vector.id}: an accepted vector carries its canonical form`);
      if (refusal !== undefined) {
        failures.push(`${vector.id}: refused (${refusal}) where Rust accepts: ${vector.note}`);
        continue;
      }
      const canonical = canonicalBytes(value as Json);
      const hex = toHex(canonical);
      if (hex !== vector.canonical_hex) {
        failures.push(`${vector.id}: wrote ${Buffer.from(canonical).toString("utf8")}, Rust wrote ${vector.canonical}`);
        continue;
      }
      assert.equal(toHex(sha256(canonical)), vector.sha256, vector.id);
      assert.equal(Buffer.from(canonical).toString("utf8"), vector.canonical, vector.id);
      // The canonical form is a document the reader accepts and writes back unchanged.
      assert.equal(toHex(canonicalBytes(parseStrict(canonical, limits))), hex, `${vector.id}: canonical bytes are not a fixed point`);
    } else {
      assert.ok(vector.refusal && REFUSAL_KINDS.includes(vector.refusal), `${vector.id}: a refused vector names a known kind`);
      assert.equal(vector.canonical_hex, undefined, vector.id);
      if (refusal === undefined) {
        failures.push(`${vector.id}: accepted (${canonicalize(value as Json)}) where Rust refuses with ${vector.refusal}: ${vector.note}`);
      } else if (refusal !== vector.refusal) {
        failures.push(`${vector.id}: refused with ${refusal}, Rust with ${vector.refusal}`);
      }
    }
  }
  assert.deepEqual(failures, []);
});

test("the vectors cover both outcomes of every category", () => {
  const byCategory = new Map<string, { accepted: number; refused: number }>();
  for (const vector of vectors()) {
    const entry = byCategory.get(vector.category) ?? { accepted: 0, refused: 0 };
    if (vector.accepted) entry.accepted++;
    else entry.refused++;
    byCategory.set(vector.category, entry);
  }
  for (const category of ["integer", "zero", "float", "exponent", "exponent-large", "duplicate-key", "encoding", "surrogate", "order", "depth", "size", "nodes", "document"]) {
    assert.ok(byCategory.has(category), `no ${category} vectors`);
  }
  for (const category of ["integer", "exponent", "exponent-large", "encoding", "depth", "size", "nodes", "document"]) {
    const entry = byCategory.get(category);
    assert.ok(entry && entry.accepted > 0 && entry.refused > 0, `${category} does not go both ways`);
  }
});

test("a JavaScript number is written as Rust writes it, or refused", () => {
  // Rewrites the old safe-integer profile refused and JSON.parse gets wrong.
  assert.equal(canonicalNumber(1.0), "1");
  assert.equal(canonicalNumber(-0), "0");
  assert.equal(canonicalNumber(4.5), "4.5");
  assert.equal(canonicalNumber(1e-7), "1e-7");
  assert.equal(canonicalNumber(0.000001), "0.000001");
  assert.equal(canonicalNumber(1e21), "1e+21");
  assert.equal(canonicalNumber(-1e21), "-1e+21");
  assert.equal(canonicalNumber(1.7976931348623157e308), "1.7976931348623157e+308");
  assert.equal(canonicalNumber(5e-324), "5e-324");
  assert.equal(canonicalNumber(2 ** 53 - 1), "9007199254740991");
  assert.equal(canonicalize({ b: -0.0, a: [1.0, 4.50] }), '{"a":[1,4.5],"b":0}');
  // A double from 2^53 up to 10^21 stands for many integers: refuse, never approximate.
  for (const value of [2 ** 53, -(2 ** 53), 2 ** 53 + 2, 1e17, 1e20, 999999999999999900000]) {
    assert.throws(() => canonicalNumber(value), { name: "CanonicalError", kind: "number_out_of_range" }, String(value));
  }
  for (const value of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    assert.throws(() => canonicalNumber(value), { name: "CanonicalError", kind: "number_out_of_range" });
  }
});

test("JSON.parse would approximate where the strict reader refuses", () => {
  // The reason the runner cannot read vectors with JSON.parse: it keeps -0,
  // rounds 2^53 + 1 and takes the last of two duplicate members.
  assert.ok(Object.is(JSON.parse("-0"), -0));
  assert.equal(JSON.parse("9007199254740993"), 9007199254740992);
  assert.deepEqual(JSON.parse('{"a":1,"a":2}'), { a: 2 });
  const bytes = (text: string) => new TextEncoder().encode(text);
  assert.equal(canonicalize(parseStrict(bytes("-0"))), "0");
  assert.throws(() => parseStrict(bytes("9007199254740993")), { kind: "number_out_of_range" });
  assert.throws(() => parseStrict(bytes('{"a":1,"a":2}')), { kind: "duplicate_key" });
  assert.throws(() => parseStrict(bytes('{"a":1,"\\u0061":2}')), { kind: "duplicate_key" });
});

test("the strict reader applies the limits it is given", () => {
  const bytes = (text: string) => new TextEncoder().encode(text);
  assert.deepEqual(parseStrict(bytes("[[[]]]"), { ...DEFAULT_LIMITS, maxDepth: 3 }), [[[]]]);
  assert.throws(() => parseStrict(bytes("[[[]]]"), { ...DEFAULT_LIMITS, maxDepth: 2 }), { kind: "too_deep" });
  assert.deepEqual(parseStrict(bytes("[1,2,3]"), { ...DEFAULT_LIMITS, maxNodes: 4 }), [1, 2, 3]);
  assert.throws(() => parseStrict(bytes("[1,2,3]"), { ...DEFAULT_LIMITS, maxNodes: 3 }), { kind: "too_many_nodes" });
  assert.throws(() => parseStrict(bytes("[1]"), { ...DEFAULT_LIMITS, maxBytes: 2 }), { kind: "too_large" });
  // A depth above the ceiling is lowered to it, as in Rust.
  assert.throws(() => parseStrict(bytes("[".repeat(127) + "]".repeat(127)), { ...DEFAULT_LIMITS, maxDepth: 5000 }), { kind: "too_deep" });
  assert.ok(Array.isArray(parseStrict(bytes("[".repeat(126) + "]".repeat(126)), { ...DEFAULT_LIMITS, maxDepth: 5000 })));
});

test("a __proto__ member read strictly is an own property", () => {
  const value = parseStrict(new TextEncoder().encode('{"__proto__":"evil","a":1}')) as Record<string, Json>;
  assert.ok(Object.hasOwn(value, "__proto__"));
  assert.equal(Object.getPrototypeOf(value), Object.prototype);
  assert.equal(canonicalize(value), '{"__proto__":"evil","a":1}');
});

test("two spellings are the same number only digit for digit", () => {
  for (const [a, b] of [["1E30", "1e+30"], ["1e+21", "1000000000000000000000"], ["1.0", "1"], ["0", "-0"], ["1e0000000000000000000017", "1e17"]]) {
    assert.ok(sameNumberValue(a!, b!) && sameNumberValue(b!, a!), `${a} and ${b}`);
  }
  for (const [a, b] of [["9007199254740993", "9007199254740992"], ["1e30", "1e31"], ["1e30", "-1e30"], ["1", "10"]]) {
    assert.ok(!sameNumberValue(a!, b!), `${a} and ${b}`);
  }
  for (const text of ["", "-", "1.", ".5", "+1", "01", "0x10", "1e"]) {
    assert.ok(!sameNumberValue(text, text), text);
  }
});
