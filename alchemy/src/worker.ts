// SPDX-License-Identifier: MIT
// Cloudflare Workers entry (wrangler bundles the .ts imports). Secrets: `wrangler secret put ALCHEMY_WEBHOOK_SIGNING_KEY`
// and `wrangler secret put SAFETOCALL_API_KEY`; other settings as [vars] in wrangler.toml.
import { handlerFromEnv } from "./handler.ts";

let cached: { env: unknown; handler: (request: Request) => Promise<Response> } | null = null;

export default {
  async fetch(request: Request, env: Record<string, string | undefined>): Promise<Response> {
    if (!cached || cached.env !== env) cached = { env, handler: handlerFromEnv(env) };
    return cached.handler(request);
  },
};
