// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { test } from "node:test";
import { constantTimeEqual, fromBase64, hmacSha256, toBase64, toHex } from "../src/crypto-util.ts";

test("HMAC-SHA256 matches RFC 4231 test case 2", async () => {
  const mac = await hmacSha256("Jefe", "what do ya want for nothing?");
  assert.equal(toHex(mac), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
});

test("base64 round trip and constant-time compare", () => {
  const bytes = new Uint8Array([0, 1, 2, 250, 251, 255]);
  assert.deepEqual(fromBase64(toBase64(bytes)), bytes);
  assert.equal(constantTimeEqual("abc", "abc"), true);
  assert.equal(constantTimeEqual("abc", "abd"), false);
  assert.equal(constantTimeEqual("abc", "abcd"), false);
  assert.equal(constantTimeEqual("", ""), true);
});
