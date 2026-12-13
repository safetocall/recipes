// SPDX-License-Identifier: MIT
/**
 * Run a Web-standard handler `(Request) => Promise<Response>` on plain Node (node:http).
 * The raw body is passed through unchanged (signature checks need the exact bytes).
 */
import { createServer, type IncomingMessage, type Server } from "node:http";

const MAX_BODY = 512 * 1024;

export function serve(handler: (request: Request) => Promise<Response>, port: number, host = "0.0.0.0"): Server {
  const server = createServer(async (req: IncomingMessage, res) => {
    try {
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of req) {
        size += (chunk as Buffer).length;
        if (size > MAX_BODY) {
          res.writeHead(413, { "content-type": "application/json" }).end('{"error":"body too large"}');
          return;
        }
        chunks.push(chunk as Buffer);
      }
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === "string") headers.set(k, v);
        else if (Array.isArray(v)) headers.set(k, v.join(", "));
      }
      const method = req.method ?? "GET";
      const request = new Request(`http://${req.headers.host ?? "localhost"}${req.url ?? "/"}`, {
        method,
        headers,
        ...(method === "GET" || method === "HEAD" ? {} : { body: Buffer.concat(chunks) }),
      });
      const response = await handler(request);
      const out: Record<string, string> = {};
      response.headers.forEach((v, k) => (out[k] = v));
      res.writeHead(response.status, out).end(Buffer.from(await response.arrayBuffer()));
    } catch {
      if (!res.headersSent) res.writeHead(500, { "content-type": "application/json" });
      res.end('{"error":"internal error"}');
    }
  });
  server.listen(port, host);
  return server;
}
