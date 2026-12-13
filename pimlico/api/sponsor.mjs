// SPDX-License-Identifier: MIT
// Vercel Function (Node.js runtime). Vercel runs `npm run build` first (tsc -> dist/).
// Set PIMLICO_WEBHOOK_SECRET and SAFETOCALL_API_KEY in the project's environment variables.
// Webhook URL = https://<your-project>.vercel.app/api/sponsor
import { handlerFromEnv } from "../dist/handler.js";

const handler = handlerFromEnv(process.env);

export async function POST(request) {
  return handler(request);
}
