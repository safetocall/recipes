// SPDX-License-Identifier: MIT
/**
 * Test helper: a fetch stand-in for the SafeToCall HTTP API (and an optional JSON-RPC node for eth_getCode).
 * No network. Not used at run time.
 */
export type Spec =
  | { answer: Record<string, unknown>; delayMs?: number }
  | { status: number; body?: unknown; headers?: Record<string, string> }
  | { network: true }
  | { hang: true };

export const NC = ["business logic and economic bugs (this is not an audit)", "phishing sites, stolen keys and plain transfers"];
export const ANSWERS = {
  noFlags: { verdict: "no_flags_found", reason: "no warning signal in the checks that ran", not_checked: NC, complete: true },
  caution: { verdict: "caution", reason: "upgrade authority is a single key", not_checked: NC, complete: true, caution_kind: "issuer_control" },
  stop: { verdict: "stop", reason: "the code was upgraded less than 24 h ago", not_checked: NC, complete: true },
  // full answers (API key) whose caution texts the gate rules read
  cautionStanding: {
    verdict: "caution",
    reason: "upgrade authority is a single key",
    not_checked: NC,
    complete: true,
    caution_kind: "issuer_control",
    verdict_signals: ["upgrade authority 0x5555555555555555555555555555555555555555 ends in a single key"],
  },
  cautionChange: {
    verdict: "caution",
    reason: "code changed recently",
    not_checked: NC,
    complete: true,
    verdict_signals: ["code changed 3.0 h ago (implementation 0x6666666666666666666666666666666666666666)"],
  },
  partial: { verdict: "caution", reason: "check not finished yet", not_checked: NC, complete: false, pending: { retry_after_s: 8 } },
  unknownVerdict: { verdict: "safe", reason: "x", not_checked: NC },
  noNotChecked: { verdict: "no_flags_found", reason: "x", not_checked: [] },
} as const;

export interface Seen {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
}

export function stubFetch(table: Record<string, Spec>, options: { rpc?: Record<string, string>; rpcUrl?: string } = {}) {
  const seen: Seen[] = [];
  const fn = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((v, k) => (headers[k] = v));
    const body = typeof init?.body === "string" ? init.body : null;
    seen.push({ url, method: init?.method ?? "GET", headers, body });
    if (options.rpcUrl && url === options.rpcUrl) {
      const req = JSON.parse(body ?? "{}");
      const code = options.rpc?.[String(req.params?.[0]).toLowerCase()] ?? "0x6080";
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: code }), { status: 200, headers: { "content-type": "application/json" } });
    }
    const m = /\/v1\/contract\/(\d+)\/(0x[0-9a-fA-F]{40})$/.exec(url);
    if (!m) return new Response('{"error":"not found"}', { status: 404 });
    const spec = table[m[2].toLowerCase()] ?? table["*"];
    if (!spec) return new Response('{"error":"no stub for this address"}', { status: 404 });
    const signal = init?.signal ?? undefined;
    const wait = (ms: number) =>
      new Promise<void>((resolve, reject) => {
        const t = setTimeout(resolve, ms);
        signal?.addEventListener("abort", () => {
          clearTimeout(t);
          reject(Object.assign(new Error("aborted"), { name: "TimeoutError" }));
        });
      });
    if ("hang" in spec) {
      await wait(10 * 60_000);
      throw Object.assign(new Error("aborted"), { name: "TimeoutError" });
    }
    if ("network" in spec) throw new TypeError("fetch failed");
    if ("status" in spec) {
      return new Response(spec.body === undefined ? "" : JSON.stringify(spec.body), { status: spec.status, headers: { "content-type": "application/json", ...(spec.headers ?? {}) } });
    }
    if (spec.delayMs) await wait(spec.delayMs);
    return new Response(JSON.stringify({ ...spec.answer, query: { chain_id: Number(m[1]), address: m[2] } }), { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return { fetch: fn, seen };
}

/** Placeholder addresses used in tests and examples (not real contracts). */
export const ADDR = {
  account: "0x1111111111111111111111111111111111111111",
  target: "0x2222222222222222222222222222222222222222",
  token: "0x3333333333333333333333333333333333333333",
  spender: "0x4444444444444444444444444444444444444444",
  person: "0x5555555555555555555555555555555555555555",
  delegate: "0x6666666666666666666666666666666666666666",
  factory: "0x7777777777777777777777777777777777777777",
  other: "0x8888888888888888888888888888888888888888",
} as const;

/** A valid-format test key (never a real key). */
export const TEST_API_KEY = `stc_free_${"T".repeat(43)}`;
