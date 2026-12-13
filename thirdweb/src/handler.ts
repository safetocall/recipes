// SPDX-License-Identifier: MIT
/**
 * thirdweb sponsorship-policy "server verifier" that asks SafeToCall about the contracts a sponsored transaction
 * calls, and answers {"isAllowed": false, "reason": ...} when the shared rules say block.
 *
 * thirdweb docs (read 2026-12-13): https://portal.thirdweb.com/transactions/policies (same text at
 * /wallets/sponsorship-policies), "Server Verifier":
 *   request:  POST {"clientId": string, "chainId": number, "userOp": {"sender", "targets": string[], "gasLimit",
 *             "gasPrice", "data"?: {"targets": string[], "callDatas": string[], "values": string[]}}}
 *             headers: Content-Type, Referer "https://api.thirdweb.com", plus "any additional headers you need"
 *   answer:   HTTP 200 {"isAllowed": boolean, "reason"?: string}
 * The docs describe no request signature. This handler therefore requires a shared secret in a header you add
 * in the dashboard (project > account abstraction > settings): THIRDWEB_VERIFIER_HEADER: THIRDWEB_VERIFIER_SECRET.
 */
import { constantTimeEqual } from "./safetocall/crypto-util.ts";
import { gateOptionsFromEnv, type EnvLike } from "./safetocall/env.ts";
import { createGate, type Gate, type GateOptions } from "./safetocall/gate.ts";
import { decisionLine, json, readBody, type LogFn } from "./safetocall/http-util.ts";
import { viewFromCalls } from "./safetocall/view.ts";

export const RECIPE = "safetocall-recipe-thirdweb/0.1.0";
export const DEFAULT_SECRET_HEADER = "x-safetocall-verifier-secret";
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

export interface ThirdwebHandlerOptions {
  /** Shared secret thirdweb sends as an additional header (at least 24 characters). */
  secret: string;
  /** Header name (default x-safetocall-verifier-secret). */
  secretHeader?: string;
  /** Optional: only answer for this thirdweb client id. */
  clientId?: string;
  gate: GateOptions | Gate;
  log?: LogFn | null;
}

/** The calls of the verifier body. `data` (targets / callDatas / values) is what lets approvals be read. */
export function callsFromBody(userOp: Record<string, unknown>): { calls: Array<{ to: unknown; value: unknown; data: unknown; via: string }>; problems: string[] } {
  const problems: string[] = [];
  const calls: Array<{ to: unknown; value: unknown; data: unknown; via: string }> = [];
  const targets = Array.isArray(userOp.targets) ? userOp.targets : null;
  const data = isObj(userOp.data) ? userOp.data : null;
  if (data) {
    const t = Array.isArray(data.targets) ? data.targets : null;
    const d = Array.isArray(data.callDatas) ? data.callDatas : null;
    const v = Array.isArray(data.values) ? data.values : [];
    if (!t || !d) {
      problems.push("userOp.data has no targets / callDatas arrays");
    } else if (t.length !== d.length || (v.length !== 0 && v.length !== t.length)) {
      problems.push(`userOp.data lengths differ: ${t.length} targets, ${d.length} callDatas, ${v.length} values`);
    } else {
      t.forEach((to, i) => calls.push({ to, data: d[i], value: v.length ? v[i] : "0", via: `data[${i}]` }));
      const inData = new Set(t.map((x) => String(x).toLowerCase()));
      for (const x of targets ?? []) if (!inData.has(String(x).toLowerCase())) problems.push(`userOp.targets lists ${String(x).slice(0, 42)}, which is not in userOp.data`);
    }
  } else if (targets) {
    // Without data the calldata is unknown: each target is still checked (a stop still denies), but approvals inside
    // the calls cannot be read, so the result is "no verdict" (denied by default).
    targets.forEach((to, i) => calls.push({ to, data: "0x", value: "0", via: `targets[${i}]` }));
    problems.push("userOp.data is missing: calldata not in the request, approvals inside the calls were not read");
  } else {
    problems.push("userOp has neither data nor targets");
  }
  if (calls.length === 0 && problems.length === 0) problems.push("userOp has no call");
  return { calls, problems };
}

export function createThirdwebHandler(options: ThirdwebHandlerOptions): (request: Request) => Promise<Response> {
  if (typeof options.secret !== "string" || options.secret.length < 24) {
    throw new Error("THIRDWEB_VERIFIER_SECRET is not set or shorter than 24 characters (thirdweb does not sign verifier requests)");
  }
  const header = (options.secretHeader ?? DEFAULT_SECRET_HEADER).toLowerCase();
  if (!/^[a-z0-9-]{3,64}$/.test(header)) throw new Error("THIRDWEB_VERIFIER_HEADER must be a plain header name");
  const gate: Gate = "check" in options.gate ? (options.gate as Gate) : createGate(options.gate as GateOptions);
  const log = options.log === undefined ? (line: string) => console.log(line) : options.log;

  return async (request: Request): Promise<Response> => {
    if (request.method !== "POST") return json(405, { error: "POST only" }, { allow: "POST" });
    if (!constantTimeEqual(request.headers.get(header) ?? "", options.secret)) return json(401, { error: `missing or wrong ${header} header` });
    const raw = await readBody(request);
    if (raw === null) return json(413, { error: "body too large" });
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      body = undefined;
    }
    const b = isObj(body) ? body : {};
    if (options.clientId && b.clientId !== options.clientId) {
      return json(200, { isAllowed: false, reason: "SafeToCall gate: request for another thirdweb client id" });
    }
    const userOp = isObj(b.userOp) ? b.userOp : {};
    const { calls, problems } = callsFromBody(userOp);
    if (!isObj(body)) problems.unshift("request body is not a JSON object");
    else if (!isObj(b.userOp)) problems.unshift("request has no userOp object");
    const view = viewFromCalls(b.chainId, userOp.sender, calls, problems);
    try {
      const result = await gate.check(view, "thirdweb:server-verifier");
      log?.(decisionLine("thirdweb", result));
      return json(200, { isAllowed: result.approve, reason: result.reason });
    } catch (error) {
      log?.(JSON.stringify({ at: new Date().toISOString(), platform: "thirdweb", approve: false, reason: `gate error: ${(error as Error)?.name ?? "Error"}` }));
      return json(200, { isAllowed: false, reason: "SafeToCall gate: internal error, not sponsored" });
    }
  };
}

export function handlerFromEnv(env: EnvLike, extra: { fetch?: typeof fetch; log?: LogFn | null } = {}) {
  return createThirdwebHandler({
    secret: env.THIRDWEB_VERIFIER_SECRET ?? "",
    ...(env.THIRDWEB_VERIFIER_HEADER ? { secretHeader: env.THIRDWEB_VERIFIER_HEADER } : {}),
    ...(env.THIRDWEB_CLIENT_ID ? { clientId: env.THIRDWEB_CLIENT_ID } : {}),
    gate: gateOptionsFromEnv(env, RECIPE, { fetch: extra.fetch }),
    log: extra.log !== undefined ? extra.log : env.STC_LOG === "0" ? null : undefined,
  });
}
