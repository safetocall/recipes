// SPDX-License-Identifier: MIT
// Plain Node (>= 22.18 runs this .ts file directly):  node src/server.ts
// Env: see README.md. PORT defaults to 8787. Point the Gas Manager policy's webhookUrl at https://<your host>/
import { handlerFromEnv } from "./handler.ts";
import { serve } from "./safetocall/node-server.ts";

const port = Number(process.env.PORT ?? 8787);
serve(handlerFromEnv(process.env), port);
console.log(`SafeToCall sponsorship webhook (Alchemy Gas Manager) listening on :${port}`);
