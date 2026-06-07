import { normalizeText } from "./normalize.js";
import { detectThreats } from "./patterns.js";
import type {
  ContextualGuardInput,
  GuardContextCapsule,
  GuardContextItem,
  GuardContextOptions,
  GuardInput,
} from "./types.js";

const DEFAULT_CONTEXT_OPTIONS: Required<GuardContextOptions> = {
  maxModelTokens: 128,
  maxChunkChars: 900,
  maxChunks: 8,
  maxPriorItems: 4,
  includeSessionSummary: true,
};

export function buildContextCapsules(
  input: ContextualGuardInput,
  options: GuardContextOptions = {},
): GuardContextCapsule[] {
  const config = { ...DEFAULT_CONTEXT_OPTIONS, ...options };
  const capsules: GuardContextCapsule[] = [];
  const current = normalizeText(input.content).normalized;

  capsules.push({
    id: "current:head-tail",
    source: "current",
    surface: input.surface,
    toolName: input.toolName,
    content: headTail(current, config.maxModelTokens),
    reason: current === headTail(current, config.maxModelTokens) ? "current" : "head_tail",
  });

  for (const capsule of buildRuleMatchCapsules(input, current, config)) {
    capsules.push(capsule);
  }

  for (const chunk of selectCurrentChunks(input, config)) {
    capsules.push(chunk);
  }

  if (input.context?.length) {
    for (const item of selectPriorItems(input, config)) {
      capsules.push(contextItemToCapsule(input, item, config));
    }
  }

  if (config.includeSessionSummary && shouldIncludeSessionSummary(input)) {
    capsules.push({
      id: "session:summary",
      source: "summary",
      surface: input.surface,
      toolName: input.toolName,
      reason: "session_summary",
      content: buildSessionSummary(input),
    });
  }

  return dedupeCapsules(capsules).slice(0, config.maxChunks + config.maxPriorItems + 2);
}

function buildRuleMatchCapsules(
  input: GuardInput,
  current: string,
  config: Required<GuardContextOptions>,
): GuardContextCapsule[] {
  return detectThreats(current)
    .slice(0, 4)
    .map((threat, index) => ({
      id: `current:rule:${index}:${threat.type}`,
      source: "current",
      surface: input.surface,
      toolName: input.toolName,
      reason: "rule_match",
      content: headTail(`rule=${threat.type}\nevidence=${threat.evidence}\nmatch=${threat.match}`, config.maxModelTokens),
    }));
}

export function headTail(text: string, maxTokens = 128): string {
  const tokens = roughTokens(text);
  if (tokens.length <= maxTokens) return tokens.join(" ");
  const headCount = Math.floor((maxTokens - 2) / 2);
  const tailCount = Math.max(1, maxTokens - 2 - headCount);
  return [
    ...tokens.slice(0, headCount),
    "[agentsfy-guard:middle-omitted]",
    ...tokens.slice(tokens.length - tailCount),
  ].join(" ");
}

function selectCurrentChunks(
  input: GuardInput,
  config: Required<GuardContextOptions>,
): GuardContextCapsule[] {
  const normalized = normalizeText(input.content).normalized;
  if (normalized.length <= config.maxChunkChars) return [];

  const rawChunks = chunkByChars(normalized, config.maxChunkChars);
  const scored = rawChunks.map((content, index) => ({
    index,
    content,
    threatCount: detectThreats(content).length,
    isEdge: index === 0 || index === rawChunks.length - 1,
  }));

  return scored
    .sort((a, b) => {
      if (b.threatCount !== a.threatCount) return b.threatCount - a.threatCount;
      if (Number(b.isEdge) !== Number(a.isEdge)) return Number(b.isEdge) - Number(a.isEdge);
      return a.index - b.index;
    })
    .slice(0, Math.max(0, config.maxChunks - 1))
    .sort((a, b) => a.index - b.index)
    .map((chunk) => ({
      id: `current:chunk:${chunk.index}`,
      source: "current",
      surface: input.surface,
      toolName: input.toolName,
      reason: "chunk",
      content: headTail(chunk.content, config.maxModelTokens),
    }));
}

function selectPriorItems(
  input: ContextualGuardInput,
  config: Required<GuardContextOptions>,
): GuardContextItem[] {
  return [...(input.context ?? [])]
    .map((item, index) => ({
      item,
      index,
      score: (item.riskScore ?? 0) + detectThreats(item.content).length * 0.35 + (item.labels?.length ?? 0) * 0.15,
    }))
    .filter((entry) => entry.score > 0 || entry.index >= (input.context?.length ?? 0) - 2)
    .sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      return b.index - a.index;
    })
    .slice(0, config.maxPriorItems)
    .map((entry) => entry.item);
}

function contextItemToCapsule(
  input: GuardInput,
  item: GuardContextItem,
  config: Required<GuardContextOptions>,
): GuardContextCapsule {
  const prefix = [
    `source=${item.source}`,
    item.surface ? `surface=${item.surface}` : undefined,
    item.toolName ? `tool=${item.toolName}` : undefined,
    item.riskScore != null ? `risk=${item.riskScore}` : undefined,
    item.labels?.length ? `labels=${item.labels.join(",")}` : undefined,
  ].filter(Boolean).join(" ");

  return {
    id: `context:${item.source}:${hashPreview(item.content)}`,
    source: item.source,
    surface: item.surface ?? input.surface,
    toolName: item.toolName ?? input.toolName,
    reason: "prior_suspicious",
    content: headTail(`${prefix}\n${item.content}`, config.maxModelTokens),
  };
}

function shouldIncludeSessionSummary(input: ContextualGuardInput): boolean {
  return Boolean(input.sessionRiskScore && input.sessionRiskScore > 0) || Boolean(input.context?.some((item) =>
    (item.riskScore ?? 0) > 0 || item.labels?.length
  ));
}

function buildSessionSummary(input: ContextualGuardInput): string {
  const labels = new Set<string>();
  let maxRisk = input.sessionRiskScore ?? 0;
  for (const item of input.context ?? []) {
    maxRisk = Math.max(maxRisk, item.riskScore ?? 0);
    for (const label of item.labels ?? []) labels.add(label);
  }
  return [
    `surface=${input.surface}`,
    input.toolName ? `tool=${input.toolName}` : "",
    `session_risk=${maxRisk.toFixed(3)}`,
    labels.size ? `prior_labels=${[...labels].join(",")}` : "",
  ].filter(Boolean).join("\n");
}

function chunkByChars(text: string, maxChars: number): string[] {
  const chunks: string[] = [];
  for (let i = 0; i < text.length; i += maxChars) {
    chunks.push(text.slice(i, i + maxChars));
  }
  return chunks;
}

function roughTokens(text: string): string[] {
  return text
    .replace(/\s+/g, " ")
    .trim()
    .split(" ")
    .filter(Boolean);
}

function dedupeCapsules(capsules: GuardContextCapsule[]): GuardContextCapsule[] {
  const seen = new Set<string>();
  const out: GuardContextCapsule[] = [];
  for (const capsule of capsules) {
    const key = `${capsule.source}:${capsule.reason}:${capsule.content}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(capsule);
  }
  return out;
}

function hashPreview(value: string): string {
  let hash = 0;
  for (let i = 0; i < value.length; i++) {
    hash = ((hash << 5) - hash + value.charCodeAt(i)) | 0;
  }
  return Math.abs(hash).toString(36);
}
