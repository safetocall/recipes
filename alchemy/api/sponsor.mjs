// SPDX-License-Identifier: MIT
// Vercel Function (Node.js runtime). Vercel runs `npm run build` first (tsc -> dist/).
// Set ALCHEMY_WEBHOOK_SIGNING_KEY and SAFETOCALL_API_KEY in the project's environment variables.
// webhookUrl = https://<your-project>.vercel.app/api/sponsor
import { handlerFromEnv } from "../dist/handler.js";

const handler = handlerFromEnv(process.env);

export async function POST(request) {
  return handler(request);
}
