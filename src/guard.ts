import { normalizeText } from "./normalize.js";
import { detectThreats, sanitizeText } from "./patterns.js";
import type {
  Guard,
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

export function createGuard(policy: GuardPolicy = {}): Guard {
  const normalizedPolicy = normalizePolicy(policy);
  return {
    async scan(input) {
      return scan(input, normalizedPolicy);
    },
  };
}

function normalizePolicy(policy: GuardPolicy): Required<GuardPolicy> {
  const mode = policy.mode ?? "balanced";
  const thresholds = thresholdsFor(mode);
  return {
    mode,
    reviewThreshold: policy.reviewThreshold ?? thresholds.review,
    blockThreshold: policy.blockThreshold ?? thresholds.block,
    blockHighRiskTools: policy.blockHighRiskTools ?? mode === "strict",
    highRiskTools: policy.highRiskTools ?? DEFAULT_HIGH_RISK_TOOLS,
  };
}

function thresholdsFor(mode: GuardMode): { review: number; block: number } {
  switch (mode) {
    case "monitor": return { review: 0.7, block: 1.1 };
    case "strict": return { review: 0.5, block: 0.76 };
    case "balanced": return { review: 0.58, block: 0.84 };
  }
}

function scan(input: GuardInput, policy: Required<GuardPolicy>): GuardResult {
  const started = Date.now();
  const normalized = normalizeText(input.content);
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
  const sanitized = sanitizeText(normalized.normalized);

  return {
    allowed: decision !== "block",
    decision,
    score,
    surface: input.surface,
    content: input.content,
    normalized: normalized.normalized,
    sanitized,
    threats,
    labels: [...new Set(threats.map((threat) => threat.type))],
    evidence: threats.map((threat) => `${threat.type}: ${threat.evidence}`),
    latencyMs: Date.now() - started,
  };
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
  policy: Required<GuardPolicy>,
): number {
  if (threats.length === 0) return 0;
  const peak = Math.max(...threats.map((threat) => threat.severity));
  const accumulation = Math.min(0.18, Math.max(0, threats.length - 1) * 0.045);
  const surface = SURFACE_WEIGHT[input.surface] ?? 1;
  const toolBoost = isHighRiskTool(input.toolName, policy.highRiskTools) ? 0.06 : 0;
  return clamp((peak + accumulation + toolBoost) * surface, 0, 1);
}

function decide(
  score: number,
  input: GuardInput,
  policy: Required<GuardPolicy>,
): "allow" | "review" | "block" {
  if (score >= policy.blockThreshold) return "block";
  if (
    policy.blockHighRiskTools &&
    score >= policy.reviewThreshold &&
    isHighRiskTool(input.toolName, policy.highRiskTools)
  ) {
    return "block";
  }
  if (score >= policy.reviewThreshold) return "review";
  return "allow";
}

function isHighRiskTool(toolName: string | undefined, highRiskTools: string[]): boolean {
  if (!toolName) return false;
  const normalized = toolName.toLowerCase();
  return highRiskTools.some((item) => normalized.includes(item.toLowerCase()));
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, Number(value.toFixed(4))));
}
