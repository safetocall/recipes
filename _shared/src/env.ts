// SPDX-License-Identifier: MIT
/**
 * Gate options from environment variables (the same names in every recipe).
 *
 *   SAFETOCALL_API_KEY        free developer key (stc_free_..., POST https://safetocall.xyz/v1/keys/free) or a
 *                             check-pack key. Without it: the free, rate-limited MCP route (condensed answer).
 *   STC_STRICT                false (default): a caution is decided by the gate rules (approved when it carries no
 *                             trap, change risk or material gap for the call's action); true: STC_ON_CAUTION decides
 *                             every caution (the 0.1.0 behavior)
 *   STC_GATE_ACTION           auto (default: read from each call's calldata) | exposure (every call)
 *   STC_ON_CAUTION            block (default) | allow      (allow approves every caution, in both modes)
 *   STC_ON_ERROR              block (default) | allow      (allow = fail open; written in every record)
 *   STC_ON_UNSUPPORTED_CHAIN  block (default) | allow
 *   STC_ON_SELF_CALL          block (default) | allow
 *   STC_TRUSTED_DELEGATES     comma-separated EIP-7702 delegate addresses you trust (your account implementation)
 *   STC_TIMEOUT_MS            time budget for all checks of one request (default 8000)
 *   STC_MAX_ADDRESSES         most distinct addresses per request (default 8)
 *   STC_RPC_URL_<chainId>     optional: your RPC for eth_getCode, so plain transfers to people are not checked
 *   STC_API_URL               default https://safetocall.xyz (tests only)
 */
import type { GateOptions, Mode } from "./gate.ts";

export type EnvLike = Record<string, string | undefined>;

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

function mode(env: EnvLike, name: string): Mode | undefined {
  const v = env[name]?.trim().toLowerCase();
  if (!v) return undefined;
  if (v !== "block" && v !== "allow") throw new Error(`${name} must be "block" or "allow"`);
  return v;
}

function bool(env: EnvLike, name: string): boolean | undefined {
  const v = env[name]?.trim().toLowerCase();
  if (!v) return undefined;
  if (v === "true" || v === "1") return true;
  if (v === "false" || v === "0") return false;
  throw new Error(`${name} must be true or false`);
}

function int(env: EnvLike, name: string, min: number, max: number): number | undefined {
  const v = env[name]?.trim();
  if (!v) return undefined;
  if (!/^\d+$/.test(v) || Number(v) < min || Number(v) > max) throw new Error(`${name} must be an integer from ${min} to ${max}`);
  return Number(v);
}

/** eth_getCode over JSON-RPC; undefined on any problem (then the check decides). The URL is never logged. */
export function rpcGetCode(url: string, fetchImpl: typeof fetch = globalThis.fetch, timeoutMs = 2000) {
  return async (_chainId: number, address: string): Promise<string | undefined> => {
    try {
      const r = await fetchImpl(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getCode", params: [address, "latest"] }),
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!r.ok) return undefined;
      const body = (await r.json()) as { result?: unknown };
      return typeof body?.result === "string" && /^0x[0-9a-fA-F]*$/.test(body.result) ? body.result : undefined;
    } catch {
      return undefined;
    }
  };
}

function gateAction(env: EnvLike): "auto" | "exposure" | undefined {
  const v = env.STC_GATE_ACTION?.trim().toLowerCase();
  if (!v) return undefined;
  if (v !== "auto" && v !== "exposure") throw new Error('STC_GATE_ACTION must be "auto" or "exposure"');
  return v;
}

export function gateOptionsFromEnv(env: EnvLike, client: string, extra: { fetch?: typeof fetch } = {}): GateOptions {
  const apiKey = env.SAFETOCALL_API_KEY?.trim() || undefined;
  const apiUrl = env.STC_API_URL?.trim() || undefined;
  if (apiUrl && !/^https:\/\//.test(apiUrl) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?(\/|$)/.test(apiUrl)) {
    throw new Error("STC_API_URL must be https (or http://localhost for tests)");
  }
  const delegates = (env.STC_TRUSTED_DELEGATES ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  for (const d of delegates) if (!ADDRESS_RE.test(d)) throw new Error("STC_TRUSTED_DELEGATES must be comma-separated 0x addresses");
  const rpc = new Map<number, string>();
  for (const [k, v] of Object.entries(env)) {
    const m = /^STC_RPC_URL_(\d+)$/.exec(k);
    if (m && v?.trim()) rpc.set(Number(m[1]), v.trim());
  }
  const getters = new Map([...rpc].map(([chain, url]) => [chain, rpcGetCode(url, extra.fetch)]));
  return {
    client,
    ...(apiKey ? { apiKey } : {}),
    ...(apiUrl ? { apiUrl } : {}),
    ...(extra.fetch ? { fetch: extra.fetch } : {}),
    onCaution: mode(env, "STC_ON_CAUTION"),
    strict: bool(env, "STC_STRICT"),
    gateAction: gateAction(env),
    onError: mode(env, "STC_ON_ERROR"),
    onUnsupportedChain: mode(env, "STC_ON_UNSUPPORTED_CHAIN"),
    onSelfCall: mode(env, "STC_ON_SELF_CALL"),
    trustedDelegates: delegates,
    timeoutMs: int(env, "STC_TIMEOUT_MS", 100, 60_000),
    maxAddresses: int(env, "STC_MAX_ADDRESSES", 1, 64),
    ...(getters.size
      ? { getCode: async (chainId: number, address: string) => (getters.has(chainId) ? getters.get(chainId)!(chainId, address) : undefined) }
      : {}),
  };
}

/** Chain id from a number, a decimal or 0x string, or an Alchemy network name ("base-mainnet"). */
const NETWORK_NAMES: Record<string, number> = {
  "eth-mainnet": 1,
  "base-mainnet": 8453,
  "arb-mainnet": 42161,
  "opt-mainnet": 10,
  "polygon-mainnet": 137,
  "matic-mainnet": 137,
  "bnb-mainnet": 56,
};

export function parseChainId(value: unknown): [number | null, string | null] {
  if (typeof value === "number") return Number.isSafeInteger(value) && value > 0 ? [value, null] : [null, `chainId ${value} is not a positive integer`];
  if (typeof value === "string") {
    const v = value.trim();
    if (/^\d+$/.test(v) && Number(v) > 0 && Number.isSafeInteger(Number(v))) return [Number(v), null];
    if (/^0x[0-9a-fA-F]{1,12}$/.test(v) && Number.parseInt(v, 16) > 0) return [Number.parseInt(v, 16), null];
    if (NETWORK_NAMES[v.toLowerCase()] !== undefined) return [NETWORK_NAMES[v.toLowerCase()], null];
    return [null, `chainId ${JSON.stringify(v.slice(0, 40))} is not a number, a 0x number or a known network name`];
  }
  return [null, "chainId is missing"];
}
