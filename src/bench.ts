#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { createGuard } from "./guard.js";
import type { GuardDecision, GuardSurface } from "./types.js";

interface Fixture {
  name: string;
  surface: GuardSurface;
  content: string;
  toolName?: string;
  expected: GuardDecision;
}

async function main() {
  const fixturePath = process.argv[2] ?? defaultFixturePath();
  const fixtures = JSON.parse(await readFile(fixturePath, "utf8")) as Fixture[];
  const guard = createGuard({ mode: "balanced" });
  const started = Date.now();
  const rows = [];
  let passed = 0;

  for (const item of fixtures) {
    const result = await guard.scan({
      surface: item.surface,
      content: item.content,
      toolName: item.toolName,
    });
    const ok = item.expected === result.decision;
    if (ok) passed++;
    rows.push({
      name: item.name,
      expected: item.expected,
      actual: result.decision,
      score: result.score,
      latencyMs: result.latencyMs,
      ok,
      labels: result.labels,
    });
  }

  const summary = {
    total: fixtures.length,
    passed,
    failed: fixtures.length - passed,
    accuracy: Number((passed / fixtures.length).toFixed(4)),
    latencyMs: Date.now() - started,
    rows,
  };
  console.log(JSON.stringify(summary, null, 2));
  if (summary.failed > 0) process.exitCode = 1;
}

function defaultFixturePath(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  return resolve(here, "../fixtures/smoke.json");
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
