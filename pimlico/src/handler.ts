// SPDX-License-Identifier: MIT
/**
 * Pimlico sponsorship-policy webhook that asks SafeToCall about the contracts a UserOperation calls,
 * and answers {"sponsor": false} when the shared rules say block.
 *
 * Pimlico docs (read 2026-12-13): https://docs.pimlico.io/guides/how-to/sponsorship-policies/webhook
 *   request:  {"type": "user_operation.sponsorship.requested", "data": {"object": {userOperation, entryPoint,
 *             chainId, sponsorshipPolicyId, apiKey}}}   (+ "user_operation.sponsorship.finalized", same object)
 *   answer:   {"sponsor": true | false}
 *   signing:  @pimlico/webhook (svix); secret in the sponsorship policy settings (see verify.ts)
 *
 * The payload carries an `apiKey`. This handler runs on YOUR server; it never logs, stores or forwards that
 * field. SafeToCall receives only chain id + contract address. Do not point a Pimlico webhook at a server you
 * do not control.
 */
import { gateOptionsFromEnv, type EnvLike } from "./safetocall/env.ts";
import { createGate, type Gate, type GateOptions } from "./safetocall/gate.ts";
import { decisionLine, json, readBody, type LogFn } from "./safetocall/http-util.ts";
import { viewFromUserOperation } from "./safetocall/view.ts";
import { signingKeyFromSecret, verifyWebhook } from "./verify.ts";

export const RECIPE = "safetocall-recipe-pimlico/0.1.0";
export const REQUESTED = "user_operation.sponsorship.requested";
export const FINALIZED = "user_operation.sponsorship.finalized";
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

export interface PimlicoHandlerOptions {
  /** pim_whsec_... from the sponsorship policy settings. */
  webhookSecret: string;
  gate: GateOptions | Gate;
  log?: LogFn | null;
  now?: () => number;
}

export function createPimlicoHandler(options: PimlicoHandlerOptions): (request: Request) => Promise<Response> {
  if (typeof options.webhookSecret !== "string" || !options.webhookSecret.trim()) throw new Error("PIMLICO_WEBHOOK_SECRET is not set (pim_whsec_..., sponsorship policy settings)");
  const key = signingKeyFromSecret(options.webhookSecret);
  const gate: Gate = "check" in options.gate ? (options.gate as Gate) : createGate(options.gate as GateOptions);
  const log = options.log === undefined ? (line: string) => console.log(line) : options.log;
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));

  return async (request: Request): Promise<Response> => {
    if (request.method !== "POST") return json(405, { error: "POST only" }, { allow: "POST" });
    const raw = await readBody(request);
    if (raw === null) return json(413, { error: "body too large" });
    const v = await verifyWebhook(raw, request.headers, key, now());
    if (!v.ok) return json(401, { error: `webhook signature: ${v.why}` });
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      return json(400, { error: "body is not JSON" });
    }
    const type = isObj(body) ? body.type : undefined;
    const object = isObj(body) && isObj(body.data) && isObj(body.data.object) ? body.data.object : {};
    // never keep the developer's Pimlico apiKey anywhere
    const policyId = typeof object.sponsorshipPolicyId === "string" ? object.sponsorshipPolicyId.slice(0, 80) : null;
    if (type === FINALIZED) return json(200, {});
    if (type !== REQUESTED) return json(400, { error: "Unknown webhook type" });
    const view = viewFromUserOperation(object.userOperation, object.chainId);
    try {
      const result = await gate.check(view, "pimlico:sponsorship.requested");
      log?.(decisionLine("pimlico", result, { sponsorship_policy_id: policyId, entry_point: typeof object.entryPoint === "string" ? object.entryPoint.slice(0, 42) : null }));
      return json(200, { sponsor: result.approve });
    } catch (error) {
      log?.(JSON.stringify({ at: new Date().toISOString(), platform: "pimlico", approve: false, reason: `gate error: ${(error as Error)?.name ?? "Error"}` }));
      return json(200, { sponsor: false });
    }
  };
}

export function handlerFromEnv(env: EnvLike, extra: { fetch?: typeof fetch; log?: LogFn | null; now?: () => number } = {}) {
  return createPimlicoHandler({
    webhookSecret: env.PIMLICO_WEBHOOK_SECRET ?? "",
    gate: gateOptionsFromEnv(env, RECIPE, { fetch: extra.fetch }),
    log: extra.log !== undefined ? extra.log : env.STC_LOG === "0" ? null : undefined,
    ...(extra.now ? { now: extra.now } : {}),
  });
}
