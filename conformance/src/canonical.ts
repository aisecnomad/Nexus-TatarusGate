/**
 * Strict JSON reading and RFC 8785 canonical JSON, as `crates/tatarus-canon`
 * defines them (decision V9, `Range`). This module is a consumer of the Rust
 * rule, not a profile of its own: `tests/fixtures/conformance/canonical/`
 * holds the vectors Rust wrote and `test/canonical-vectors.test.ts` replays
 * them here.
 *
 * Numbers are IEEE 754 doubles, as every JSON implementation this product
 * talks to reads them. An integer up to 2^53 - 1 in magnitude is held exactly
 * whatever its spelling, so `1.0`, `1e0` and `-0` are `1`, `1` and `0`. Every
 * number from 2^53 up to 10^21 is refused however it is written: a reader
 * that keeps integers exact and one that reads doubles take such a number
 * differently, and its canonical form is plain digits, which is the spelling
 * they disagree on. From 10^21 up the canonical form has an exponent, and a
 * number is accepted only when what was written means exactly what that form
 * says. Where this module cannot hold a number faithfully it refuses; it never
 * approximates.
 *
 * Objects have names sorted by UTF-16 code units. Arrays keep order. Strings
 * are escaped as RFC 8785 section 3.2.2.2 lists: the quote, the backslash and
 * the control characters below U+0020, nothing else. A lone surrogate has no
 * canonical form and is refused.
 */

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/** The kinds of refusal, named as the Rust reader's `ParseError` variants are. */
export type RefusalKind =
  | "too_large"
  | "byte_order_mark"
  | "invalid_utf8"
  | "too_deep"
  | "too_many_nodes"
  | "duplicate_key"
  | "number_out_of_range"
  | "syntax"
  | "trailing_data";

export class CanonicalError extends Error {
  readonly kind: RefusalKind;
  constructor(kind: RefusalKind, message: string) {
    super(message);
    this.name = "CanonicalError";
    this.kind = kind;
  }
}

/** What one JSON text may cost to read. The fields mirror `tatarus_canon::Limits`. */
export interface Limits {
  /** Largest input, in bytes. */
  maxBytes: number;
  /** Deepest nesting: a scalar alone is at depth 0 and each container around a value adds one. */
  maxDepth: number;
  /** Most values: every scalar, array and object counts, and so does every member of an object. */
  maxNodes: number;
}

/** The defaults of an MCP request: 1 MiB, 64 levels, 200,000 values. */
export const DEFAULT_LIMITS: Readonly<Limits> = Object.freeze({ maxBytes: 1024 * 1024, maxDepth: 64, maxNodes: 200_000 });

/** The deepest nesting any limits can allow; a larger `maxDepth` is lowered to it. */
export const MAX_DEPTH = 126;
/** The longest number literal, in characters. */
export const MAX_NUMBER_SPELLING = 4096;
/** The longest spelling of a number of 10^21 or more in magnitude. */
const MAX_LARGE_NUMBER_SPELLING = 64;

const TWO_POW_53 = 2 ** 53;
const TEN_POW_21 = 1e21;

/**
 * The canonical text of a double, or a refusal where no faithful text exists.
 * RFC 8785 writes the ECMAScript `Number.prototype.toString` of the value;
 * `-0` is written `0`, and a value from 2^53 up to 10^21 in magnitude is
 * refused because this module cannot know which integer it stands for.
 */
export function canonicalNumber(value: number): string {
  if (!Number.isFinite(value)) throw new CanonicalError("number_out_of_range", "NaN and the infinities have no JSON form");
  if (value === 0) return "0";
  const magnitude = Math.abs(value);
  if (magnitude >= TWO_POW_53 && magnitude < TEN_POW_21) {
    throw new CanonicalError("number_out_of_range", "a number from 2^53 up to 10^21 cannot be told from its neighbours");
  }
  return String(value);
}

export function canonicalize(value: Json): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return canonicalNumber(value);
  if (typeof value === "string") {
    if (!value.isWellFormed()) throw new CanonicalError("syntax", "strings require paired Unicode surrogates");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((item) => canonicalize(item)).join(",")}]`;
  if (typeof value === "object") {
    // The default sort compares UTF-16 code units, which is RFC 8785 section 3.2.3.
    const keys = Object.keys(value).sort();
    return `{${keys
      .filter((key) => Object.hasOwn(value, key))
      .map((key) => {
        const desc = Object.getOwnPropertyDescriptor(value, key);
        return `${canonicalize(key)}:${canonicalize(desc?.value as Json)}`;
      })
      .join(",")}}`;
  }
  throw new CanonicalError("syntax", "unsupported value");
}

export function canonicalBytes(value: Json): Uint8Array {
  return new TextEncoder().encode(canonicalize(value));
}

/**
 * Whether two spellings of a JSON number denote one decimal value, compared
 * digit for digit so that no double takes part. A text that is not a JSON
 * number is not the same as anything.
 */
export function sameNumberValue(a: string, b: string): boolean {
  const x = normaliseDecimal(a);
  const y = normaliseDecimal(b);
  return x !== undefined && y !== undefined && x.negative === y.negative && x.digits === y.digits && x.exponent === y.exponent;
}

function normaliseDecimal(text: string): { negative: boolean; digits: string; exponent: bigint } | undefined {
  const match = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (!match) return undefined;
  const [, sign, whole, fraction = "", exponentText] = match;
  if (whole === undefined || (whole.length > 1 && whole.startsWith("0"))) return undefined;
  let exponent = (exponentText === undefined ? 0n : BigInt(exponentText)) - BigInt(fraction.length);
  let digits = (whole + fraction).replace(/^0+/, "");
  const trailing = /0+$/.exec(digits);
  if (trailing) {
    digits = digits.slice(0, digits.length - trailing[0].length);
    exponent += BigInt(trailing[0].length);
  }
  if (digits === "") return { negative: false, digits: "", exponent: 0n };
  return { negative: sign === "-", digits, exponent };
}

const BYTE_ORDER_MARK = [0xef, 0xbb, 0xbf];
const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;

/**
 * Reads one JSON text as `crates/tatarus-canon` does: at most `limits.maxBytes`
 * of valid UTF-8 without a byte order mark, exactly one value with nothing but
 * whitespace after it, no duplicate member names at any depth (compared after
 * unescaping), nesting at most `limits.maxDepth`, at most `limits.maxNodes`
 * values, every number literal at most 4,096 characters and denoting a finite
 * double under the V9 rule, and no lone surrogate. Everything else is refused
 * with the kind the Rust reader reports.
 */
export function parseStrict(bytes: Uint8Array, limits: Readonly<Limits> = DEFAULT_LIMITS): Json {
  if (bytes.length > limits.maxBytes) {
    throw new CanonicalError("too_large", `the input is ${bytes.length} bytes, more than the limit of ${limits.maxBytes}`);
  }
  if (BYTE_ORDER_MARK.every((byte, index) => bytes[index] === byte)) {
    throw new CanonicalError("byte_order_mark", "the input starts with a byte order mark");
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new CanonicalError("invalid_utf8", "the input is not valid UTF-8");
  }
  const reader = new Reader(text, Math.min(limits.maxDepth, MAX_DEPTH), limits.maxNodes);
  const value = reader.document();
  return value;
}

class Reader {
  private position = 0;
  private nodes = 0;
  private readonly text: string;
  private readonly maxDepth: number;
  private readonly maxNodes: number;

  constructor(text: string, maxDepth: number, maxNodes: number) {
    this.text = text;
    this.maxDepth = maxDepth;
    this.maxNodes = maxNodes;
  }

  document(): Json {
    this.whitespace();
    const value = this.value(0);
    this.whitespace();
    if (this.position < this.text.length) {
      throw new CanonicalError("trailing_data", "the input continues after the JSON value");
    }
    return value;
  }

  private syntax(what: string): never {
    throw new CanonicalError("syntax", `the input is not well-formed JSON: ${what}`);
  }

  private whitespace(): void {
    while (this.position < this.text.length) {
      const c = this.text.charCodeAt(this.position);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) this.position++;
      else break;
    }
  }

  private countNode(): void {
    this.nodes++;
    if (this.nodes > this.maxNodes) {
      throw new CanonicalError("too_many_nodes", `the document has more than ${this.maxNodes} values`);
    }
  }

  private enter(depth: number): number {
    const inner = depth + 1;
    if (inner > this.maxDepth) {
      throw new CanonicalError("too_deep", `arrays and objects are nested more than ${this.maxDepth} deep`);
    }
    return inner;
  }

  private literal(word: string, value: Json): Json {
    if (!this.text.startsWith(word, this.position)) this.syntax("a truncated literal");
    this.position += word.length;
    this.countNode();
    return value;
  }

  private value(depth: number): Json {
    if (this.position >= this.text.length) this.syntax("the input ends too early");
    const c = this.text[this.position];
    switch (c) {
      case "{":
        return this.object(depth);
      case "[":
        return this.array(depth);
      case '"':
        this.countNode();
        return this.string();
      case "t":
        return this.literal("true", true);
      case "f":
        return this.literal("false", false);
      case "n":
        return this.literal("null", null);
      default:
        if (c === "-" || (c !== undefined && c >= "0" && c <= "9")) {
          this.countNode();
          return this.number();
        }
        return this.syntax("an unexpected character");
    }
  }

  private array(depth: number): Json {
    const inner = this.enter(depth);
    this.countNode();
    this.position++; // [
    const items: Json[] = [];
    this.whitespace();
    if (this.text[this.position] === "]") {
      this.position++;
      return items;
    }
    for (;;) {
      this.whitespace();
      items.push(this.value(inner));
      this.whitespace();
      const c = this.text[this.position];
      if (c === ",") {
        this.position++;
        continue;
      }
      if (c === "]") {
        this.position++;
        return items;
      }
      this.syntax("a missing comma or bracket");
    }
  }

  private object(depth: number): Json {
    const inner = this.enter(depth);
    this.countNode();
    this.position++; // {
    const object: { [key: string]: Json } = {};
    const seen = new Set<string>();
    this.whitespace();
    if (this.text[this.position] === "}") {
      this.position++;
      return object;
    }
    for (;;) {
      this.whitespace();
      if (this.text[this.position] !== '"') this.syntax("a member name must be a string");
      const key = this.string();
      if (seen.has(key)) throw new CanonicalError("duplicate_key", "an object has two members with the same name");
      seen.add(key);
      this.countNode(); // the member
      this.whitespace();
      if (this.text[this.position] !== ":") this.syntax("a missing colon");
      this.position++;
      this.whitespace();
      const value = this.value(inner);
      // A plain assignment of `__proto__` would set the prototype; JSON.parse
      // makes it an own property, and so does this.
      Object.defineProperty(object, key, { value, enumerable: true, writable: true, configurable: true });
      this.whitespace();
      const c = this.text[this.position];
      if (c === ",") {
        this.position++;
        continue;
      }
      if (c === "}") {
        this.position++;
        return object;
      }
      this.syntax("a missing comma or brace");
    }
  }

  private hex4(): number {
    const digits = this.text.slice(this.position, this.position + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(digits)) this.syntax("a \\u escape needs four hex digits");
    this.position += 4;
    return parseInt(digits, 16);
  }

  private string(): string {
    this.position++; // opening quote
    let out = "";
    for (;;) {
      if (this.position >= this.text.length) this.syntax("an unterminated string");
      const c = this.text.charCodeAt(this.position);
      if (c === 0x22) {
        this.position++;
        return out;
      }
      if (c < 0x20) this.syntax("a raw control character inside a string");
      if (c !== 0x5c) {
        out += this.text[this.position];
        this.position++;
        continue;
      }
      this.position++; // backslash
      const e = this.text[this.position];
      this.position++;
      switch (e) {
        case '"': out += '"'; break;
        case "\\": out += "\\"; break;
        case "/": out += "/"; break;
        case "b": out += "\b"; break;
        case "f": out += "\f"; break;
        case "n": out += "\n"; break;
        case "r": out += "\r"; break;
        case "t": out += "\t"; break;
        case "u": {
          const unit = this.hex4();
          if (unit >= 0xdc00 && unit <= 0xdfff) this.syntax("a low surrogate with no high surrogate before it");
          if (unit >= 0xd800 && unit <= 0xdbff) {
            if (this.text[this.position] !== "\\" || this.text[this.position + 1] !== "u") {
              this.syntax("a high surrogate with no low surrogate after it");
            }
            this.position += 2;
            const low = this.hex4();
            if (low < 0xdc00 || low > 0xdfff) this.syntax("a high surrogate with no low surrogate after it");
            out += String.fromCharCode(unit, low);
          } else {
            out += String.fromCharCode(unit);
          }
          break;
        }
        default:
          this.syntax("an escape JSON does not have");
      }
    }
  }

  private number(): number {
    NUMBER.lastIndex = this.position;
    const match = NUMBER.exec(this.text);
    if (!match || match.index !== this.position) this.syntax("a malformed number");
    const token = match[0];
    this.position += token.length;
    const outOfRange = (why: string): never => {
      throw new CanonicalError("number_out_of_range", `a number cannot be read without loss as a double: ${why}`);
    };
    if (token.length > MAX_NUMBER_SPELLING) outOfRange("the literal is longer than 4,096 characters");
    const value = Number(token);
    if (!Number.isFinite(value)) outOfRange("it is too large for a double");
    const magnitude = Math.abs(value);
    if (magnitude < TWO_POW_53) return value === 0 ? 0 : value;
    if (magnitude < TEN_POW_21) outOfRange("it is from 2^53 up to 10^21 in magnitude");
    if (token.length > MAX_LARGE_NUMBER_SPELLING) outOfRange("a spelling of 10^21 or more is longer than 64 characters");
    if (!/[.eE]/.test(token)) outOfRange("plain digits of 10^21 or more are never the canonical form");
    if (!sameNumberValue(token, String(value))) outOfRange("the double it reads as is not the number written");
    return value;
  }
}
