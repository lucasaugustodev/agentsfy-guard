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
