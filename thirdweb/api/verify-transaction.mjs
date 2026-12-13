// SPDX-License-Identifier: MIT
// Vercel Function (Node.js runtime). Vercel runs `npm run build` first (tsc -> dist/).
// Set THIRDWEB_VERIFIER_SECRET and SAFETOCALL_API_KEY in the project's environment variables.
// Verifier URL = https://<your-project>.vercel.app/api/verify-transaction
import { handlerFromEnv } from "../dist/handler.js";

const handler = handlerFromEnv(process.env);

export async function POST(request) {
  return handler(request);
}
