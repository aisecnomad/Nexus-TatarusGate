import assert from "node:assert/strict";
import test from "node:test";
import { approvalCode, hmacSha256, sha256, sha256Hex, toHex } from "../src/sha256.ts";

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

// FIPS 180-4 known answers, as published in the NIST examples for SHA-256.
const NIST_SHA256: ReadonlyArray<readonly [label: string, input: string, digest: string]> = [
  ["empty string", "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  ["abc", "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
  [
    "56-byte two-block message",
    "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  ],
  [
    "one million 'a'",
    "a".repeat(1_000_000),
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
  ],
];

test("sha256 reproduces the NIST known answers, as bytes and as hex", () => {
  for (const [label, input, digest] of NIST_SHA256) {
    assert.equal(sha256Hex(input), digest, label);
    assert.equal(toHex(sha256(utf8(input))), digest, label);
    assert.equal(sha256(utf8(input)).length, 32, label);
  }
});

test("sha256 hashes the bytes of a view, not its whole backing buffer", () => {
  const backing = utf8("xxabcxx");
  const view = backing.subarray(2, 5);
  assert.equal(toHex(sha256(view)), NIST_SHA256[1]![2]);
  assert.equal(toHex(view), "616263");
});

test("hmacSha256 reproduces the RFC 4231 known answers", () => {
  // Test case 1: a 20-byte key of 0x0b.
  assert.equal(
    toHex(hmacSha256(new Uint8Array(20).fill(0x0b), utf8("Hi There"))),
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
  );
  // Test case 2: a key shorter than the block.
  assert.equal(
    toHex(hmacSha256(utf8("Jefe"), utf8("what do ya want for nothing?"))),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
  );
  // Test case 6: a 131-byte key, longer than the block, so it is hashed first.
  assert.equal(
    toHex(
      hmacSha256(
        new Uint8Array(131).fill(0xaa),
        utf8("Test Using Larger Than Block-Size Key - Hash Key First"),
      ),
    ),
    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
  );
});

test("approvalCode is eight characters from the no-lookalike alphabet and keyed", () => {
  const digest = NIST_SHA256[1]![2];
  const code = approvalCode("key", digest);
  assert.match(code, /^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{8}$/);
  assert.equal(approvalCode("key", digest), code);
  assert.notEqual(approvalCode("other key", digest), code);
  assert.notEqual(approvalCode("key", NIST_SHA256[0]![2]), code);
});
