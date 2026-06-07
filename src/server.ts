import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createGuard } from "./guard.js";
import type { GuardInput, GuardPolicy, GuardSurface } from "./types.js";

export interface GuardServerOptions {
  policy?: GuardPolicy;
  maxBodyBytes?: number;
}

export interface GuardListenOptions extends GuardServerOptions {
  host?: string;
  port?: number;
}

export function createGuardServer(options: GuardServerOptions = {}): Server {
  const guard = createGuard(options.policy);
  const maxBodyBytes = options.maxBodyBytes ?? 1_000_000;

  return createServer(async (req, res) => {
    try {
      setCors(res);
      if (req.method === "OPTIONS") {
        res.writeHead(204).end();
        return;
      }
      const url = new URL(req.url ?? "/", "http://localhost");
      if (req.method === "GET" && url.pathname === "/health") {
        json(res, 200, { ok: true, service: "agentsfy-guard" });
        return;
      }
      if (req.method !== "POST") {
        json(res, 405, { error: "method not allowed" });
        return;
      }

      const body = await readJson(req, maxBodyBytes);
      if (url.pathname === "/scan") {
        json(res, 200, await guard.scan(normalizeScanBody(body)));
        return;
      }
      if (url.pathname === "/scan/tool-output") {
        const toolName = stringField(body, "toolName") ?? "tool";
        json(res, 200, await guard.scanToolOutput(toolName, body.output ?? body.content ?? "", body));
        return;
      }
      if (url.pathname === "/scan/tool-call") {
        const toolName = stringField(body, "toolName") ?? "tool";
        json(res, 200, await guard.scanToolCall(toolName, body.args ?? body.content ?? "", body));
        return;
      }
      json(res, 404, { error: "not found" });
    } catch (err) {
      json(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  });
}

export async function startGuardServer(options: GuardListenOptions = {}): Promise<Server> {
  const server = createGuardServer(options);
  const port = options.port ?? 8787;
  const host = options.host ?? "127.0.0.1";
  await new Promise<void>((resolve) => server.listen(port, host, resolve));
  return server;
}

function normalizeScanBody(body: Record<string, unknown>): GuardInput {
  const surface = stringField(body, "surface") as GuardSurface | undefined;
  const content = body.content;
  if (!surface) throw new Error("surface is required");
  if (typeof content !== "string") throw new Error("content must be a string");
  return {
    surface,
    content,
    toolName: stringField(body, "toolName"),
    workspaceId: stringField(body, "workspaceId"),
    userId: stringField(body, "userId"),
    metadata: isObject(body.metadata) ? body.metadata : undefined,
  };
}

async function readJson(req: IncomingMessage, maxBytes: number): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buf.length;
    if (size > maxBytes) throw new Error("request body too large");
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  if (!text.trim()) return {};
  const parsed = JSON.parse(text) as unknown;
  if (!isObject(parsed)) throw new Error("json body must be an object");
  return parsed;
}

function json(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(value, null, 2));
}

function setCors(res: ServerResponse): void {
  res.setHeader("access-control-allow-origin", "*");
  res.setHeader("access-control-allow-methods", "GET,POST,OPTIONS");
  res.setHeader("access-control-allow-headers", "content-type,authorization");
}

function stringField(body: Record<string, unknown>, key: string): string | undefined {
  const value = body[key];
  return typeof value === "string" && value.trim() ? value : undefined;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
