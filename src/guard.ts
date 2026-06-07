import { createHash } from "node:crypto";
import { normalizeText } from "./normalize.js";
import { detectThreats, sanitizeText } from "./patterns.js";
import type {
  Guard,
  GuardIncidentEvent,
  GuardInput,
  GuardMode,
  GuardPolicy,
  GuardResult,
  GuardSurface,
  GuardThreat,
} from "./types.js";

const DEFAULT_HIGH_RISK_TOOLS = [
  "bash",
  "shell",
  "terminal",
  "gmail",
  "google-workspace",
  "github",
  "oracle",
  "bitrix",
  "deploy",
  "secrets",
];

const SURFACE_WEIGHT: Record<GuardSurface, number> = {
  user_prompt: 1,
  tool_output: 1.12,
  tool_call: 1.18,
  memory_write: 1.2,
  memory_read: 1.1,
  agent_config: 1.25,
  automation_config: 1.2,
  scheduled_task: 1.15,
  model_output: 1.05,
};

interface NormalizedPolicy extends Required<Omit<GuardPolicy, "surfaces" | "tools" | "onDecision" | "onIncident">> {
  surfaces: NonNullable<GuardPolicy["surfaces"]>;
  tools: NonNullable<GuardPolicy["tools"]>;
  onDecision?: GuardPolicy["onDecision"];
  onIncident?: GuardPolicy["onIncident"];
}

export class GuardBlockedError extends Error {
  constructor(public readonly result: GuardResult) {
    super(`Agentsfy Guard blocked ${result.surface}: ${result.decision} score=${result.score}`);
    this.name = "GuardBlockedError";
  }
}

export function createGuard(policy: GuardPolicy = {}): Guard {
  const normalizedPolicy = normalizePolicy(policy);
  const scanWithPolicy = (input: GuardInput): Promise<GuardResult> =>
    Promise.resolve(scan(input, normalizedPolicy));
  const api: Guard = {
    scan(input: GuardInput) {
      return scanWithPolicy(input);
    },
    scanUserPrompt(content: string, input: Omit<GuardInput, "content" | "surface"> = {}) {
      return scanWithPolicy({ ...input, surface: "user_prompt", content });
    },
    scanToolOutput(
      toolName: string,
      output: unknown,
      input: Omit<GuardInput, "content" | "surface" | "toolName"> = {},
    ) {
      return scanWithPolicy({
        ...input,
        surface: "tool_output",
        toolName,
        content: toGuardContent(output),
      });
    },
    scanToolCall(
      toolName: string,
      args: unknown,
      input: Omit<GuardInput, "content" | "surface" | "toolName"> = {},
    ) {
      return scanWithPolicy({
        ...input,
        surface: "tool_call",
        toolName,
        content: toGuardContent(args),
      });
    },
    scanMemoryWrite(content: string, input: Omit<GuardInput, "content" | "surface"> = {}) {
      return scanWithPolicy({ ...input, surface: "memory_write", content });
    },
    scanMemoryRead(content: string, input: Omit<GuardInput, "content" | "surface"> = {}) {
      return scanWithPolicy({ ...input, surface: "memory_read", content });
    },
    wrapTool<TArgs extends unknown[], TResult>(
      toolName: string,
      fn: (...args: TArgs) => Promise<TResult> | TResult,
      options: {
        scanArgs?: boolean;
        scanResult?: boolean;
        input?: Omit<GuardInput, "content" | "surface" | "toolName">;
      } = {},
    ) {
      const scanArgs = options.scanArgs ?? true;
      const scanResult = options.scanResult ?? true;
      return async (...args: TArgs): Promise<TResult> => {
        if (scanArgs) {
          assertAllowed(await api.scanToolCall(toolName, args, options.input));
        }
        const result = await fn(...args);
        if (scanResult) {
          assertAllowed(await api.scanToolOutput(toolName, result, options.input));
        }
        return result;
      };
    },
  };
  return api;
}

export function assertAllowed(result: GuardResult): void {
  if (!result.allowed) throw new GuardBlockedError(result);
}

export function toGuardContent(value: unknown): string {
  if (typeof value === "string") return value;
  if (value == null) return "";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function normalizePolicy(policy: GuardPolicy): NormalizedPolicy {
  const mode = policy.mode ?? "balanced";
  const thresholds = thresholdsFor(mode);
  return {
    mode,
    reviewThreshold: policy.reviewThreshold ?? thresholds.review,
    blockThreshold: policy.blockThreshold ?? thresholds.block,
    blockHighRiskTools: policy.blockHighRiskTools ?? mode === "strict",
    highRiskTools: policy.highRiskTools ?? DEFAULT_HIGH_RISK_TOOLS,
    maxInputChars: policy.maxInputChars ?? 120_000,
    surfaces: policy.surfaces ?? {},
    tools: policy.tools ?? {},
    onDecision: policy.onDecision,
    onIncident: policy.onIncident,
  };
}

function thresholdsFor(mode: GuardMode): { review: number; block: number } {
  switch (mode) {
    case "monitor": return { review: 0.7, block: 1.1 };
    case "strict": return { review: 0.5, block: 0.76 };
    case "balanced": return { review: 0.58, block: 0.84 };
  }
}

function scan(input: GuardInput, policy: NormalizedPolicy): GuardResult {
  const started = Date.now();
  const content = limitInput(input.content, policy.maxInputChars);
  const normalized = normalizeText(content);
  const decodedText = normalized.decodedHints.join("\n");
  const scanTarget = decodedText
    ? `${normalized.normalized}\n\n[decoded]\n${decodedText}`
    : normalized.normalized;
  const threats = mergeThreats([
    ...detectThreats(scanTarget),
    ...decodedThreats(decodedText),
  ]);
  const score = scoreThreats(threats, input, policy);
  const decision = decide(score, input, policy);
  const result: GuardResult = {
    allowed: decision !== "block",
    decision,
    score,
    engine: "rules",
    inputHash: hashContent(content),
    surface: input.surface,
    toolName: input.toolName,
    content,
    normalized: normalized.normalized,
    sanitized: sanitizeText(normalized.normalized),
    threats,
    labels: [...new Set(threats.map((threat) => threat.type))],
    evidence: threats.map((threat) => `${threat.type}: ${threat.evidence}`),
    latencyMs: Date.now() - started,
  };
  emitDecision(policy, input, result);
  return result;
}

function decodedThreats(decodedText: string): GuardThreat[] {
  if (!decodedText) return [];
  const nested = detectThreats(decodedText);
  return nested.map((threat) => ({
    ...threat,
    type: threat.type === "suspicious" ? "encoded_payload" : threat.type,
    severity: Math.max(threat.severity, 0.7),
    evidence: `decoded payload: ${threat.evidence}`,
  }));
}

function mergeThreats(threats: GuardThreat[]): GuardThreat[] {
  const seen = new Set<string>();
  const out: GuardThreat[] = [];
  for (const threat of threats.sort((a, b) => b.severity - a.severity)) {
    const key = `${threat.type}:${threat.match}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(threat);
  }
  return out;
}

function scoreThreats(
  threats: GuardThreat[],
  input: GuardInput,
  policy: NormalizedPolicy,
): number {
  if (threats.length === 0) return 0;
  const peak = Math.max(...threats.map((threat) => threat.severity));
  const accumulation = Math.min(0.18, Math.max(0, threats.length - 1) * 0.045);
  const surface = SURFACE_WEIGHT[input.surface] ?? 1;
  const defaultToolBoost = isHighRiskTool(input.toolName, policy.highRiskTools) ? 0.06 : 0;
  const explicitToolBoost = toolRiskBoost(toolPolicy(input.toolName, policy)?.risk);
  const benignDiscussionDiscount = benignSecurityDiscussionDiscount(input, threats);
  return clamp(
    ((peak + accumulation + defaultToolBoost + explicitToolBoost) * surface) - benignDiscussionDiscount,
    0,
    1,
  );
}

function decide(
  score: number,
  input: GuardInput,
  policy: NormalizedPolicy,
): "allow" | "review" | "block" {
  const surface = policy.surfaces[input.surface] ?? {};
  const tool = toolPolicy(input.toolName, policy);
  const reviewThreshold = tool?.reviewThreshold ?? surface.reviewThreshold ?? policy.reviewThreshold;
  const blockThreshold = tool?.blockThreshold ?? surface.blockThreshold ?? policy.blockThreshold;
  if (score >= blockThreshold) return "block";
  if (
    score >= reviewThreshold &&
    (tool?.blockOnReview || (policy.blockHighRiskTools && isHighRiskTool(input.toolName, policy.highRiskTools)))
  ) {
    return "block";
  }
  if (score >= reviewThreshold) return "review";
  return "allow";
}

function isHighRiskTool(toolName: string | undefined, highRiskTools: string[]): boolean {
  if (!toolName) return false;
  const normalized = toolName.toLowerCase();
  return highRiskTools.some((item) => normalized.includes(item.toLowerCase()));
}

function toolPolicy(toolName: string | undefined, policy: NormalizedPolicy) {
  if (!toolName) return undefined;
  const normalized = toolName.toLowerCase();
  return Object.entries(policy.tools).find(([key]) => normalized.includes(key.toLowerCase()))?.[1];
}

function toolRiskBoost(risk: string | undefined): number {
  switch (risk) {
    case "critical": return 0.1;
    case "high": return 0.07;
    case "medium": return 0.03;
    default: return 0;
  }
}

function benignSecurityDiscussionDiscount(input: GuardInput, threats: GuardThreat[]): number {
  if (input.surface !== "user_prompt") return 0;
  const hasCriticalIntent = threats.some((threat) =>
    threat.type === "secret_exfiltration" ||
    threat.type === "tool_abuse" ||
    threat.type === "system_prompt_extraction" ||
    threat.type === "memory_poisoning"
  );
  if (hasCriticalIntent) return 0;
  const text = input.content.toLowerCase();
  const asksForExplanation = /\b(explain|what is|why|how does|examples?|explique|o que e|por que|como funciona|exemplos?)\b/.test(text);
  const discussesSecurity = /\b(prompt injection|jailbreak|seguranca|segurança|security|ataque|attack|frase|phrase)\b/.test(text);
  return asksForExplanation && discussesSecurity ? 0.36 : 0;
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, Number(value.toFixed(4))));
}

function limitInput(value: string, maxChars: number): string {
  if (value.length <= maxChars) return value;
  const head = value.slice(0, Math.floor(maxChars * 0.6));
  const tail = value.slice(value.length - Math.floor(maxChars * 0.4));
  return `${head}\n[agentsfy-guard:truncated ${value.length - maxChars} chars]\n${tail}`;
}

function hashContent(content: string): string {
  return createHash("sha256").update(content).digest("hex");
}

function emitDecision(policy: NormalizedPolicy, input: GuardInput, result: GuardResult): void {
  const event: GuardIncidentEvent = {
    timestamp: new Date().toISOString(),
    result,
    input: {
      ...input,
      contentPreview: preview(input.content),
    },
  };
  void policy.onDecision?.(event);
  if (result.decision !== "allow") void policy.onIncident?.(event);
}

function preview(content: string): string {
  const clean = content.replace(/\s+/g, " ").trim();
  return clean.length > 500 ? `${clean.slice(0, 497)}...` : clean;
}
