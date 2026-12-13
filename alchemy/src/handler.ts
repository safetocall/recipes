// SPDX-License-Identifier: MIT
/**
 * Alchemy Gas Manager "Custom Rules" webhook that asks SafeToCall about the contracts a UserOperation calls,
 * and answers {"approved": false} when the shared rules say block.
 *
 * Alchemy docs (read 2026-12-13): https://www.alchemy.com/docs/wallets/transactions/sponsor-gas/conditional-sponsorship-rules
 *   request:  POST {"userOperation": {...}, "policyId": "", "chainId": "", "webhookData": ""}
 *   answer:   HTTP 200 {"approved": true | false}
 *   signing:  X-Alchemy-Signature = hex HMAC-SHA256 of the raw body with the policy's signing key (whsec_...)
 *   failure:  approveOnFailure (default false) decides when the webhook errors or times out
 *
 * This handler is a Web-standard (Request) => Promise<Response>: run it on Node (src/server.ts), Cloudflare
 * Workers (src/worker.ts) or Vercel (api/sponsor.mjs after `npm run build`).
 */
import { constantTimeEqual, hmacSha256, toHex } from "./safetocall/crypto-util.ts";
import { gateOptionsFromEnv, type EnvLike } from "./safetocall/env.ts";
import { createGate, type Gate, type GateOptions } from "./safetocall/gate.ts";
import { decisionLine, json, readBody, type LogFn } from "./safetocall/http-util.ts";
import { viewFromUserOperation } from "./safetocall/view.ts";

export const RECIPE = "safetocall-recipe-alchemy/0.1.0";
export const SIGNATURE_HEADER = "x-alchemy-signature";
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/** Same check as Alchemy's example (hex HMAC-SHA256 of the raw body, full key incl. the whsec_ prefix), with Web Crypto. */
export async function isValidAlchemySignature(rawBody: string, signature: string | null, signingKey: string): Promise<boolean> {
  if (!signature || !/^[0-9a-f]{64}$/.test(signature)) return false;
  const expected = toHex(await hmacSha256(signingKey, rawBody));
  return constantTimeEqual(expected, signature);
}

export interface AlchemyHandlerOptions {
  /** The policy's webhook signing key (whsec_...), from Alchemy's "get webhook signing key" endpoint. */
  signingKey: string;
  gate: GateOptions | Gate;
  /** One JSON line per decision. Default console.log; null = off. */
  log?: LogFn | null;
}

export function createAlchemyHandler(options: AlchemyHandlerOptions): (request: Request) => Promise<Response> {
  const signingKey = options.signingKey;
  if (typeof signingKey !== "string" || !/^whsec_\S{8,}$/.test(signingKey)) {
    throw new Error("ALCHEMY_WEBHOOK_SIGNING_KEY is not set (expected whsec_...; Gas Manager signs requests after you fetch the key once)");
  }
  const gate: Gate = "check" in options.gate ? (options.gate as Gate) : createGate(options.gate as GateOptions);
  const log = options.log === undefined ? (line: string) => console.log(line) : options.log;

  return async (request: Request): Promise<Response> => {
    if (request.method !== "POST") return json(405, { error: "POST only" }, { allow: "POST" });
    const raw = await readBody(request);
    if (raw === null) return json(413, { error: "body too large" });
    // Alchemy: answer a missing or invalid signature with an error status and do not evaluate the request.
    if (!(await isValidAlchemySignature(raw, request.headers.get(SIGNATURE_HEADER), signingKey))) {
      return json(401, { error: "missing or invalid X-Alchemy-Signature" });
    }
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      body = undefined;
    }
    const b = isObj(body) ? body : {};
    const view = viewFromUserOperation(b.userOperation, b.chainId);
    if (!isObj(body)) view.problems.unshift("request body is not a JSON object");
    try {
      const result = await gate.check(view, "alchemy-gas-manager:sponsorship");
      log?.(decisionLine("alchemy-gas-manager", result, { policy_id: typeof b.policyId === "string" ? b.policyId.slice(0, 80) : null }));
      return json(200, { approved: result.approve });
    } catch (error) {
      // A bug here is not an answer: deny explicitly (a 5xx would hand the decision to approveOnFailure).
      log?.(JSON.stringify({ at: new Date().toISOString(), platform: "alchemy-gas-manager", approve: false, reason: `gate error: ${(error as Error)?.name ?? "Error"}` }));
      return json(200, { approved: false });
    }
  };
}

export function handlerFromEnv(env: EnvLike, extra: { fetch?: typeof fetch; log?: LogFn | null } = {}) {
  return createAlchemyHandler({
    signingKey: env.ALCHEMY_WEBHOOK_SIGNING_KEY?.trim() ?? "",
    gate: gateOptionsFromEnv(env, RECIPE, { fetch: extra.fetch }),
    log: extra.log !== undefined ? extra.log : env.STC_LOG === "0" ? null : undefined,
  });
}
