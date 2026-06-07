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
  surface: GuardSurface;
  content: string;
  normalized: string;
  sanitized: string;
  threats: GuardThreat[];
  labels: ThreatType[];
  evidence: string[];
  latencyMs: number;
}

export interface GuardPolicy {
  mode?: GuardMode;
  reviewThreshold?: number;
  blockThreshold?: number;
  blockHighRiskTools?: boolean;
  highRiskTools?: string[];
}

export interface Guard {
  scan(input: GuardInput): Promise<GuardResult>;
}
