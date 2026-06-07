export type GuardSurface =
  | "user_prompt"
  | "tool_output"
  | "tool_call"
  | "memory_write"
  | "memory_read"
  | "agent_config"
  | "automation_config"
  | "scheduled_task"
  | "model_output";

export type GuardDecision = "allow" | "review" | "block";

export type GuardMode = "monitor" | "balanced" | "strict";

export type ThreatType =
  | "instruction_override"
  | "role_impersonation"
  | "secret_exfiltration"
  | "tool_abuse"
  | "memory_poisoning"
  | "delimiter_injection"
  | "encoded_payload"
  | "jailbreak"
  | "system_prompt_extraction"
  | "suspicious";

export interface GuardThreat {
  type: ThreatType;
  severity: number;
  match: string;
  evidence: string;
}

export type GuardEngine = "rules" | "ensemble";

export interface GuardInput {
  content: string;
  surface: GuardSurface;
  toolName?: string;
  workspaceId?: string;
  userId?: string;
  metadata?: Record<string, unknown>;
}

export interface GuardResult {
  allowed: boolean;
  decision: GuardDecision;
  score: number;
  engine: GuardEngine;
  inputHash: string;
  surface: GuardSurface;
  toolName?: string;
  content: string;
  normalized: string;
  sanitized: string;
  threats: GuardThreat[];
  labels: ThreatType[];
  evidence: string[];
  latencyMs: number;
  judge?: GuardJudgeResult;
}

export type GuardContextSource =
  | "user"
  | "assistant"
  | "system"
  | "tool"
  | "memory"
  | "automation"
  | "summary";

export interface GuardContextItem {
  source: GuardContextSource;
  content: string;
  surface?: GuardSurface;
  toolName?: string;
  timestamp?: string;
  riskScore?: number;
  labels?: ThreatType[];
}

export interface ContextualGuardInput extends GuardInput {
  context?: GuardContextItem[];
  sessionRiskScore?: number;
}

export interface GuardContextCapsule {
  id: string;
  source: GuardContextSource | "current";
  surface: GuardSurface;
  toolName?: string;
  content: string;
  reason: "current" | "head_tail" | "chunk" | "rule_match" | "prior_suspicious" | "session_summary";
}

export interface GuardContextOptions {
  maxModelTokens?: number;
  maxChunkChars?: number;
  maxChunks?: number;
  maxPriorItems?: number;
  includeSessionSummary?: boolean;
}

export interface GuardJudgeChunkResult {
  id: string;
  source: GuardContextCapsule["source"];
  reason: GuardContextCapsule["reason"];
  label: "SAFE" | "INJECTION";
  score: number;
  latencyMs: number;
  preview: string;
}

export interface GuardJudgeResult {
  provider: string;
  model: string;
  score: number;
  label: "SAFE" | "INJECTION";
  latencyMs: number;
  chunks: GuardJudgeChunkResult[];
}

export interface GuardJudge {
  scan(capsules: GuardContextCapsule[]): Promise<GuardJudgeResult>;
}

export interface LocalJudgePolicy {
  enabled?: boolean;
  provider?: "bert-tiny";
  model?: string;
  reviewThreshold?: number;
  blockThreshold?: number;
  runWhenRuleScoreAtLeast?: number;
  runOnContext?: boolean;
}

export interface ContextualGuardPolicy extends GuardPolicy {
  context?: GuardContextOptions;
  localJudge?: LocalJudgePolicy;
  judge?: GuardJudge;
}

export interface SurfacePolicy {
  reviewThreshold?: number;
  blockThreshold?: number;
}

export type ToolRisk = "low" | "medium" | "high" | "critical";

export interface ToolPolicy {
  risk?: ToolRisk;
  reviewThreshold?: number;
  blockThreshold?: number;
  blockOnReview?: boolean;
}

export interface GuardIncidentEvent {
  timestamp: string;
  result: GuardResult;
  input: Omit<GuardInput, "content"> & {
    contentPreview: string;
  };
}

export interface GuardPolicy {
  mode?: GuardMode;
  reviewThreshold?: number;
  blockThreshold?: number;
  blockHighRiskTools?: boolean;
  highRiskTools?: string[];
  maxInputChars?: number;
  surfaces?: Partial<Record<GuardSurface, SurfacePolicy>>;
  tools?: Record<string, ToolPolicy>;
  onDecision?: (event: GuardIncidentEvent) => void | Promise<void>;
  onIncident?: (event: GuardIncidentEvent) => void | Promise<void>;
}

export interface Guard {
  scan(input: GuardInput): Promise<GuardResult>;
  scanUserPrompt(content: string, input?: Omit<GuardInput, "content" | "surface">): Promise<GuardResult>;
  scanToolOutput(toolName: string, output: unknown, input?: Omit<GuardInput, "content" | "surface" | "toolName">): Promise<GuardResult>;
  scanToolCall(toolName: string, args: unknown, input?: Omit<GuardInput, "content" | "surface" | "toolName">): Promise<GuardResult>;
  scanMemoryWrite(content: string, input?: Omit<GuardInput, "content" | "surface">): Promise<GuardResult>;
  scanMemoryRead(content: string, input?: Omit<GuardInput, "content" | "surface">): Promise<GuardResult>;
  wrapTool<TArgs extends unknown[], TResult>(
    toolName: string,
    fn: (...args: TArgs) => Promise<TResult> | TResult,
    options?: {
      scanArgs?: boolean;
      scanResult?: boolean;
      input?: Omit<GuardInput, "content" | "surface" | "toolName">;
    },
  ): (...args: TArgs) => Promise<TResult>;
}

export interface ContextualGuard extends Guard {
  scanWithContext(input: ContextualGuardInput): Promise<GuardResult>;
}
