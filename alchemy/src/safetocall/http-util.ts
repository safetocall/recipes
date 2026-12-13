// SPDX-License-Identifier: MIT
/** Response helpers shared by the recipe handlers. */
import type { GateResult } from "./gate.ts";

export const MAX_BODY_BYTES = 512 * 1024;

export function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

/** The raw body as text, or null when it is larger than the limit. */
export async function readBody(request: Request, max = MAX_BODY_BYTES): Promise<string | null> {
  const len = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(len) && len > max) return null;
  const text = await request.text();
  return new TextEncoder().encode(text).length > max ? null : text;
}

export type LogFn = (line: string) => void;

/** One JSON line per decision: the decision and every safetocall-send/0.1 record (no secrets, no platform keys). */
export function decisionLine(platform: string, result: GateResult, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({ at: new Date().toISOString(), platform, approve: result.approve, reason: result.reason, retry_after_s: result.retry_after_s, ...extra, records: result.records });
}
