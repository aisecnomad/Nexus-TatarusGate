/**
 * Replay the shared JCS corpus (contracts/jcs/corpus) against the
 * TypeScript kernel's declared safe-integer profile. Every
 * implementation runs the same corpus; see corpus/README.md. Cases this
 * profile cannot represent are excluded in the data (`applies`), and
 * where its verdict differs from the Range profile the difference is an
 * explicit `overrides.ts` entry — never a harness special-case. The
 * count assertions are the anti-silent-skip guard: the generator writes,
 * in corpus.counts.json, how many cases each implementation is to accept
 * and to refuse, and this harness must have taken exactly that many down
 * each branch.
 *
 * The kernel canonicalises values, not text, so the harness JSON.parse()s
 * the input first. Corpus tagging only includes cases where that parse
 * is unambiguous (no duplicate keys, no BOM, valid UTF-8, shallow).
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { canonicalize, CanonicalError, type Json } from "../src/canonical.ts";

const TAG = "ts";
// The corpus is append-only, so it never has fewer cases for this
// profile than it had when this floor was last raised.
const MIN_CASES = 640;

interface Counts {
  implementations: Record<
    string,
    { cases: number; accept: number; refuse: number }
  >;
}

interface Repeat {
  prefix_b64: string;
  unit_b64: string;
  count: number;
  suffix_b64: string;
}

interface Case {
  id: string;
  applies: string[];
  input_b64?: string;
  input_repeat?: Repeat;
  verdict: string;
  canonical_b64?: string | null;
  canonical_repeat?: Repeat;
  error_class: string | null;
  overrides?: Record<string, { verdict: string; error_class: string }>;
}

function expand(spec: Repeat): Buffer {
  return Buffer.concat([
    Buffer.from(spec.prefix_b64, "base64"),
    Buffer.concat(
      Array.from({ length: spec.count }, () =>
        Buffer.from(spec.unit_b64, "base64"),
      ),
    ),
    Buffer.from(spec.suffix_b64, "base64"),
  ]);
}

function errorClass(err: unknown): string {
  if (err instanceof CanonicalError) {
    if (/safe integers/.test(err.message)) return "unsafe-number";
    if (/surrogate/.test(err.message)) return "lone-surrogate";
    return "syntax";
  }
  return "syntax"; // JSON.parse refusal
}

test("shared JCS corpus (safe-integer subset)", () => {
  const path = new URL(
    "../../contracts/jcs/corpus/corpus.ndjson",
    import.meta.url,
  );
  const cases = readFileSync(path, "utf8")
    .split("\n")
    .filter((l) => l.trim())
    .map((l) => JSON.parse(l) as Case);
  const mine = cases.filter((c) => c.applies.includes(TAG));
  assert.ok(
    mine.length >= MIN_CASES,
    `corpus shrank or applies tags broke: ${mine.length}`,
  );
  let accepted = 0;
  let refused = 0;
  for (const c of mine) {
    const raw = c.input_repeat
      ? expand(c.input_repeat)
      : Buffer.from(c.input_b64 ?? "", "base64");
    const expect = c.overrides?.[TAG] ?? c;
    let got: string | undefined;
    let err: unknown;
    try {
      got = canonicalize(JSON.parse(raw.toString("utf8")) as Json);
    } catch (e) {
      err = e;
    }
    if (expect.verdict === "accept") {
      assert.equal(err, undefined, `${c.id}: refused (${String(err)}), want accept`);
      const want = c.canonical_repeat
        ? expand(c.canonical_repeat).toString("utf8")
        : Buffer.from(c.canonical_b64 ?? "", "base64").toString("utf8");
      assert.equal(got, want, `${c.id}: canonical mismatch`);
      accepted += 1;
    } else {
      assert.notEqual(err, undefined, `${c.id}: accepted as ${got}, want refuse`);
      assert.equal(
        errorClass(err),
        expect.error_class,
        `${c.id}: error class mismatch (${String(err)})`,
      );
      refused += 1;
    }
  }
  const counts = JSON.parse(
    readFileSync(
      new URL("../../contracts/jcs/corpus/corpus.counts.json", import.meta.url),
      "utf8",
    ),
  ) as Counts;
  const want = counts.implementations[TAG];
  assert.ok(want !== undefined, `corpus.counts.json has no entry for ${TAG}`);
  assert.equal(want.cases, want.accept + want.refuse);
  assert.deepEqual(
    { accept: accepted, refuse: refused },
    { accept: want.accept, refuse: want.refuse },
    "cases accepted and refused differ from corpus.counts.json",
  );
});
