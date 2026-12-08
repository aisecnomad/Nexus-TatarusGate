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

export function canonicalize(value: Json): string {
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
  if (Array.isArray(value)) return `[${value.map((item) => canonicalize(item)).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys
      .filter((key) => Object.hasOwn(value, key))
      .map((key) => {
        const desc = Object.getOwnPropertyDescriptor(value, key);
        return `${canonicalize(key)}:${canonicalize(desc?.value as Json)}`;
      })
      .join(",")}}`;
  }
  throw new CanonicalError("unsupported value");
}
