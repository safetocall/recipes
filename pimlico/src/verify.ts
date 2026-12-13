// SPDX-License-Identifier: MIT
/**
 * Pimlico sponsorship-policy webhook signature check, without dependencies (Web Crypto).
 *
 * Pimlico's docs point to the @pimlico/webhook package (pimlicolabs/pimlico-utils, packages/webhook/src/index.ts,
 * read 2026-12-13). It does:
 *   hex = bytes(base57("pim_whsec_..." without the prefix)) as hex     // alphabet without 'w'
 *   new Webhook(hex).verify(payload, headers)                          // the svix library
 * and svix takes a secret without the "whsec_" prefix as base64, so the HMAC key is base64decode(hex).
 * The svix check: headers svix-id / svix-timestamp / svix-signature (or webhook-*), timestamp within 5 minutes,
 * signature "v1,<base64 HMAC-SHA256(key, `${id}.${timestamp}.${body}`)>" (space-separated list).
 */
import { constantTimeEqual, fromBase64, hmacSha256, toBase64 } from "./safetocall/crypto-util.ts";

export const PIMLICO_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvxyz"; // as in @pimlico/webhook (no 'w')
export const TOLERANCE_S = 5 * 60;

/** base-x decode with Pimlico's alphabet (leading "1"s are zero bytes). */
export function base57Decode(text: string): Uint8Array {
  const base = BigInt(PIMLICO_ALPHABET.length);
  let zeroes = 0;
  while (zeroes < text.length && text[zeroes] === PIMLICO_ALPHABET[0]) zeroes++;
  let n = 0n;
  for (const ch of text.slice(zeroes)) {
    const i = PIMLICO_ALPHABET.indexOf(ch);
    if (i < 0) throw new Error("webhook secret has a character outside the Pimlico alphabet");
    n = n * base + BigInt(i);
  }
  let hex = n === 0n ? "" : n.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  const out = new Uint8Array(zeroes + hex.length / 2);
  for (let i = 0; i < hex.length / 2; i++) out[zeroes + i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** The HMAC key svix ends up using for a Pimlico secret (pim_whsec_...), or for a plain svix secret (whsec_...). */
export function signingKeyFromSecret(secret: string): Uint8Array {
  const s = secret.trim();
  if (s.startsWith("pim_whsec_")) {
    const bytes = base57Decode(s.slice("pim_whsec_".length));
    let hex = "";
    for (const b of bytes) hex += b.toString(16).padStart(2, "0");
    return fromBase64(hex);
  }
  if (s.startsWith("whsec_")) return fromBase64(s.slice("whsec_".length));
  throw new Error("PIMLICO_WEBHOOK_SECRET must start with pim_whsec_ (sponsorship policy settings)");
}

export type VerifyResult = { ok: true } | { ok: false; why: string };

export async function verifyWebhook(rawBody: string, headers: Headers, key: Uint8Array, nowS = Math.floor(Date.now() / 1000)): Promise<VerifyResult> {
  let id = headers.get("svix-id");
  let ts = headers.get("svix-timestamp");
  let sig = headers.get("svix-signature");
  if (!id || !ts || !sig) {
    id = headers.get("webhook-id");
    ts = headers.get("webhook-timestamp");
    sig = headers.get("webhook-signature");
  }
  if (!id || !ts || !sig) return { ok: false, why: "missing signature headers" };
  const t = Number.parseInt(ts, 10);
  if (Number.isNaN(t)) return { ok: false, why: "bad timestamp header" };
  if (nowS - t > TOLERANCE_S) return { ok: false, why: "timestamp too old" };
  if (t > nowS + TOLERANCE_S) return { ok: false, why: "timestamp too new" };
  const expected = toBase64(await hmacSha256(key, `${id}.${t}.${rawBody}`));
  for (const versioned of sig.split(" ")) {
    const [version, value] = versioned.split(",");
    if (version === "v1" && value !== undefined && constantTimeEqual(value, expected)) return { ok: true };
  }
  return { ok: false, why: "no matching signature" };
}
