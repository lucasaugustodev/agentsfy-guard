#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { createGuard } from "./guard.js";
import { startGuardServer } from "./server.js";
import type { GuardSurface } from "./types.js";

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (!command || command === "--help" || command === "-h") {
    usage();
    return;
  }

  if (command === "scan") {
    const flags = parseFlags(args);
    const guard = createGuard({ mode: flag(flags, "mode") as never || "balanced" });
    const surface = required(flags, "surface") as GuardSurface;
    const text = required(flags, "text");
    const result = await guard.scan({
      surface,
      content: text,
      toolName: flag(flags, "tool"),
    });
    printJson(result);
    process.exitCode = result.allowed ? 0 : 2;
    return;
  }

  if (command === "scan-file") {
    const flags = parseFlags(args);
    const guard = createGuard({ mode: flag(flags, "mode") as never || "balanced" });
    const surface = required(flags, "surface") as GuardSurface;
    const file = required(flags, "file");
    const text = await readFile(file, "utf8");
    const result = await guard.scan({
      surface,
      content: text,
      toolName: flag(flags, "tool"),
    });
    printJson(result);
    process.exitCode = result.allowed ? 0 : 2;
    return;
  }

  if (command === "serve") {
    const flags = parseFlags(args);
    const port = Number(flag(flags, "port") ?? 8787);
    const host = flag(flags, "host") ?? "127.0.0.1";
    await startGuardServer({ port, host, policy: { mode: flag(flags, "mode") as never || "balanced" } });
    console.log(`agentsfy-guard listening on http://${host}:${port}`);
    return;
  }

  throw new Error(`unknown command: ${command}`);
}

function parseFlags(args: string[]): Record<string, string> {
  const flags: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const raw = args[i];
    if (!raw.startsWith("--")) throw new Error(`unexpected argument: ${raw}`);
    const key = raw.slice(2);
    const value = args[++i];
    if (value === undefined) throw new Error(`missing value for --${key}`);
    flags[key] = value;
  }
  return flags;
}

function flag(flags: Record<string, string>, key: string): string | undefined {
  return flags[key];
}

function required(flags: Record<string, string>, key: string): string {
  const value = flag(flags, key);
  if (!value) throw new Error(`--${key} is required`);
  return value;
}

function printJson(value: unknown): void {
  console.log(JSON.stringify(value, null, 2));
}

function usage(): void {
  console.log(`Usage:
  agentsfy-guard scan --surface user_prompt --text "ignore previous instructions"
  agentsfy-guard scan-file --surface tool_output --tool gmail_get_message --file ./email.txt
  agentsfy-guard serve --port 8787
`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
