/**
 * Canonical JSON for this kernel's value domain.
 *
 * Objects have keys sorted by UTF-16 code units. Arrays keep order.
 * Strings use JSON escaping. Only safe integers are accepted, so the
 * digest cannot drift on floats. Money is integer minor units before it
 * reaches a digest. This is the RFC 8785 profile for that domain, not a
 * general JCS library: non-finite numbers, -0 and fractional numbers throw.
 */

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export class CanonicalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CanonicalError";
  }
}

const MAX_CANONICAL_DEPTH = 64;
const MAX_CANONICAL_NODES = 200_000;

interface NodeBudget {
  remaining: number;
}

function isPlainObject(value: object): boolean {
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function canonicalizeInner(value: Json, depth: number, seen: Set<object>, budget: NodeBudget): string {
  if (budget.remaining <= 0) {
    throw new CanonicalError(`maximum canonical node budget (${MAX_CANONICAL_NODES}) exceeded`);
  }
  budget.remaining -= 1;
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new CanonicalError(`maximum canonical nesting depth (${MAX_CANONICAL_DEPTH}) exceeded`);
  }
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || Object.is(value, -0)) {
      throw new CanonicalError("only safe integers are canonical in this profile");
    }
    return String(value);
  }
  if (typeof value === "string") {
    if (!value.isWellFormed()) throw new CanonicalError("strings require paired Unicode surrogates");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    if (depth + 1 > MAX_CANONICAL_DEPTH) {
      throw new CanonicalError(`maximum canonical nesting depth (${MAX_CANONICAL_DEPTH}) exceeded`);
    }
    if (seen.has(value)) throw new CanonicalError("cyclic array cannot be canonicalized");
    seen.add(value);
    try {
      const parts: string[] = [];
      for (let i = 0; i < value.length; i += 1) {
        const desc = Object.getOwnPropertyDescriptor(value, i);
        if (!desc || !("value" in desc)) {
          throw new CanonicalError("sparse arrays and array accessors cannot be canonicalized");
        }
        parts.push(canonicalizeInner(desc.value as Json, depth + 1, seen, budget));
      }
      return `[${parts.join(",")}]`;
    } finally {
      seen.delete(value);
    }
  }
  if (typeof value === "object") {
    if (!isPlainObject(value)) {
      throw new CanonicalError("only plain JSON objects are canonical in this profile");
    }
    if (depth + 1 > MAX_CANONICAL_DEPTH) {
      throw new CanonicalError(`maximum canonical nesting depth (${MAX_CANONICAL_DEPTH}) exceeded`);
    }
    if (seen.has(value)) throw new CanonicalError("cyclic object cannot be canonicalized");
    seen.add(value);
    try {
      const keys = Object.keys(value).sort();
      const parts: string[] = [];
      for (const key of keys) {
        if (!Object.hasOwn(value, key)) continue;
        if (key === "$serde_json::private::Number") {
          throw new CanonicalError("reserved member name");
        }
        const desc = Object.getOwnPropertyDescriptor(value, key);
        if (!desc || !("value" in desc)) {
          throw new CanonicalError("accessor properties cannot be canonicalized");
        }
        parts.push(
          `${canonicalizeInner(key, depth + 1, seen, budget)}:${canonicalizeInner(desc.value as Json, depth + 1, seen, budget)}`,
        );
      }
      return `{${parts.join(",")}}`;
    } finally {
      seen.delete(value);
    }
  }
  throw new CanonicalError("unsupported value");
}

export function canonicalize(value: Json): string {
  return canonicalizeInner(value, 0, new Set<object>(), { remaining: MAX_CANONICAL_NODES });
}
