/**
 * SHA-256 and HMAC-SHA256 over `node:crypto`. Synchronous.
 *
 * The digests are the ones FIPS 180-4 and RFC 2104 define; `test/sha256.test.ts`
 * pins the NIST and RFC 4231 known answers so that the output is checked against
 * published vectors, not against this module.
 */
import { createHash, createHmac } from "node:crypto";

export function sha256(message: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(message).digest());
}

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("hex");
}

export function sha256Hex(text: string): string {
  return toHex(sha256(new TextEncoder().encode(text)));
}

export function hmacSha256(key: Uint8Array, message: Uint8Array): Uint8Array {
  return new Uint8Array(createHmac("sha256", key).update(message).digest());
}

/** Eight-character keyed code over a digest. Crockford-like alphabet, no lookalikes. */
const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

export function approvalCode(key: string, digestHex: string): string {
  const mac = hmacSha256(new TextEncoder().encode(key), new TextEncoder().encode(digestHex));
  let code = "";
  for (let i = 0; i < 8; i++) code += CODE_ALPHABET[mac[i]! % CODE_ALPHABET.length];
  return code;
}
