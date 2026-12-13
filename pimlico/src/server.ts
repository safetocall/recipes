// SPDX-License-Identifier: MIT
// Plain Node (>= 22.18 runs this .ts file directly):  node src/server.ts
// Env: see README.md. PORT defaults to 8787. Webhook URL (sponsorship policy settings) = https://<your host>/
import { handlerFromEnv } from "./handler.ts";
import { serve } from "./safetocall/node-server.ts";

const port = Number(process.env.PORT ?? 8787);
serve(handlerFromEnv(process.env), port);
console.log(`SafeToCall sponsorship webhook (Pimlico) listening on :${port}`);
