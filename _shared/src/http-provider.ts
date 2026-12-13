// SPDX-License-Identifier: MIT
/**
 * SafeToCall over its HTTP API with an API key (a free developer key `stc_free_...` from
 * `POST https://safetocall.xyz/v1/keys/free`, or a check-pack key `stc_live_...`).
 *
 *   GET https://safetocall.xyz/v1/contract/{chain_id}/{address}
 *   Authorization: Bearer <key>
 *
 * Implements the psch/0.1 Provider interface (./psch/providers.ts): it resolves to the answer
 * object as received (the full signed answer) or rejects with ProviderError / ProviderTimeout.
 * It never decides anything; the psch core does. Only the chain id and the address are sent.
 */
import { ProviderError, ProviderTimeout, type CheckOptions, type Provider } from "./psch/providers.ts";

export const DEFAULT_API_URL = "https://safetocall.xyz";
export const API_KEY_ENV = "SAFETOCALL_API_KEY";
export const API_KEY_RE = /^stc_(live|test|free)_[A-Za-z0-9_-]{43,86}$/;
const MAX_BODY = 2 * 1024 * 1024;

export class SafeToCallHttpProvider implements Provider {
  readonly name = "safetocall";
  readonly apiUrl: string;
  private readonly apiKey: string;
  private readonly fetchImpl: typeof fetch;
  private readonly userAgent: string | null;

  constructor(options: { apiKey: string; apiUrl?: string; fetch?: typeof fetch; userAgent?: string | null }) {
    if (typeof options.apiKey !== "string" || !API_KEY_RE.test(options.apiKey)) {
      // never echo the value
      throw new Error(`${API_KEY_ENV} does not look like a SafeToCall API key (expected stc_free_... or stc_live_...)`);
    }
    this.apiKey = options.apiKey;
    this.apiUrl = (options.apiUrl ?? DEFAULT_API_URL).replace(/\/+$/, "");
    this.fetchImpl = options.fetch ?? globalThis.fetch;
    this.userAgent = options.userAgent ?? null;
  }

  async check(chainId: number, address: string, options: CheckOptions): Promise<unknown> {
    const timeout = AbortSignal.timeout(Math.max(1, Math.floor(options.timeoutMs)));
    const signal = options.signal ? AbortSignal.any([timeout, options.signal]) : timeout;
    const headers: Record<string, string> = { accept: "application/json", authorization: `Bearer ${this.apiKey}` };
    if (this.userAgent) headers["user-agent"] = this.userAgent;
    let response: Response;
    let text: string;
    try {
      response = await this.fetchImpl(`${this.apiUrl}/v1/contract/${chainId}/${address}`, { method: "GET", headers, redirect: "error", signal });
      text = await response.text();
    } catch (error) {
      const name = (error as { name?: string })?.name;
      if (name === "TimeoutError" || name === "AbortError" || timeout.aborted) throw new ProviderTimeout(`no answer within ${options.timeoutMs} ms`);
      throw new ProviderError("network", String((error as Error)?.message ?? error).slice(0, 200));
    }
    const status = response.status;
    const detail = () => {
      try {
        const body = JSON.parse(text) as Record<string, unknown>;
        const e = body?.error ?? (body?.detail as Record<string, unknown> | undefined)?.error ?? body?.detail;
        return typeof e === "string" ? `: ${e.slice(0, 160)}` : "";
      } catch {
        return "";
      }
    };
    const retry = response.headers.get("retry-after");
    const hint = retry && /^\d+$/.test(retry) ? ` (retry after ${retry} s)` : "";
    if (status === 429) throw new ProviderError("rate_limited", `HTTP 429${detail()}${hint}`);
    // 401 key not recognized, 402 no checks left / no key, 403 key revoked: no verdict, nothing charged
    if (status === 401 || status === 402 || status === 403) throw new ProviderError("refused", `HTTP ${status}${detail()}`);
    // 503 includes "check still running" when the server answers before the check is finished
    if (status < 200 || status >= 300) throw new ProviderError("http_error", `HTTP ${status}${detail()}${hint}`);
    if (text.length > MAX_BODY) throw new ProviderError("protocol", "answer too large");
    let answer: unknown;
    try {
      answer = JSON.parse(text);
    } catch {
      throw new ProviderError("protocol", "answer was not JSON");
    }
    if (!answer || typeof answer !== "object" || Array.isArray(answer)) throw new ProviderError("protocol", "answer was not a JSON object");
    return answer;
  }
}
