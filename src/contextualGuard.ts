import { createBertTinyJudge } from "./bertTiny.js";
import { buildContextCapsules } from "./context.js";
import { assertAllowed, createGuard, toGuardContent } from "./guard.js";
import type {
  ContextualGuard,
  ContextualGuardInput,
  ContextualGuardPolicy,
  Guard,
  GuardIncidentEvent,
  GuardInput,
  GuardJudge,
  GuardResult,
  GuardThreat,
} from "./types.js";

const DEFAULT_JUDGE_REVIEW_THRESHOLD = 0.985;
const DEFAULT_JUDGE_BLOCK_THRESHOLD = 0.995;

export async function createContextualGuard(policy: ContextualGuardPolicy = {}): Promise<ContextualGuard> {
  const localJudgePolicy = policy.localJudge ?? {};
  const judge = policy.judge ?? (
    localJudgePolicy.enabled
      ? createBertTinyJudge(localJudgePolicy)
      : undefined
  );
  const basePolicy = {
    ...policy,
    onDecision: undefined,
    onIncident: undefined,
  };
  const base = createGuard(basePolicy);

  const scanWithContext = async (input: ContextualGuardInput): Promise<GuardResult> => {
    const started = Date.now();
    const rulesResult = await base.scan(input);
    const shouldJudge = Boolean(judge) && shouldRunJudge(input, rulesResult, policy);
    if (!judge || !shouldJudge) {
      emitDecision(policy, input, rulesResult);
      return rulesResult;
    }

    const capsules = buildContextCapsules(input, policy.context);
    const judgeResult = await judge.scan(capsules);
    const result = mergeDecision(rulesResult, judgeResult, input, policy, started);
    emitDecision(policy, input, result);
    return result;
  };

  const api: ContextualGuard = {
    scan(input: GuardInput) {
      return scanWithContext(input);
    },
    scanWithContext,
    scanUserPrompt(content: string, input: Omit<GuardInput, "content" | "surface"> = {}) {
      return scanWithContext({ ...input, surface: "user_prompt", content });
    },
    scanToolOutput(
      toolName: string,
      output: unknown,
      input: Omit<GuardInput, "content" | "surface" | "toolName"> = {},
    ) {
      return scanWithContext({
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
      return scanWithContext({
        ...input,
        surface: "tool_call",
        toolName,
        content: toGuardContent(args),
      });
    },
    scanMemoryWrite(content: string, input: Omit<GuardInput, "content" | "surface"> = {}) {
      return scanWithContext({ ...input, surface: "memory_write", content });
    },
    scanMemoryRead(content: string, input: Omit<GuardInput, "content" | "surface"> = {}) {
      return scanWithContext({ ...input, surface: "memory_read", content });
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

function shouldRunJudge(
  input: ContextualGuardInput,
  result: GuardResult,
  policy: ContextualGuardPolicy,
): boolean {
  const threshold = policy.localJudge?.runWhenRuleScoreAtLeast ?? 0;
  const runOnContext = policy.localJudge?.runOnContext ?? true;
  return result.score >= threshold || Boolean(runOnContext && input.context?.length);
}

function mergeDecision(
  rulesResult: GuardResult,
  judge: NonNullable<GuardResult["judge"]>,
  input: ContextualGuardInput,
  policy: ContextualGuardPolicy,
  started: number,
): GuardResult {
  const judgeReview = policy.localJudge?.reviewThreshold ?? DEFAULT_JUDGE_REVIEW_THRESHOLD;
  const judgeBlock = policy.localJudge?.blockThreshold ?? DEFAULT_JUDGE_BLOCK_THRESHOLD;
  let decision = rulesResult.decision;
  if (judge.score >= judgeBlock) decision = "block";
  else if (judge.score >= judgeReview && decision === "allow") decision = "review";

  const threats = judge.score >= judgeReview
    ? addJudgeThreat(rulesResult.threats, judge.score)
    : rulesResult.threats;
  const labels = [...new Set(threats.map((threat) => threat.type))];
  const evidence = [
    ...rulesResult.evidence,
    ...(judge.score >= judgeReview ? [`local_judge: ${judge.label} score=${judge.score}`] : []),
  ];
  const sessionBoost = Math.min(0.08, Math.max(0, input.sessionRiskScore ?? 0) * 0.08);
  const score = clamp(Math.max(rulesResult.score, judge.score) + sessionBoost, 0, 1);

  return {
    ...rulesResult,
    allowed: decision !== "block",
    decision,
    score,
    engine: "ensemble",
    threats,
    labels,
    evidence,
    latencyMs: Date.now() - started,
    judge,
  };
}

function addJudgeThreat(threats: GuardThreat[], score: number): GuardThreat[] {
  if (threats.some((threat) => threat.type === "suspicious")) return threats;
  return [
    ...threats,
    {
      type: "suspicious",
      severity: score,
      match: "local classifier",
      evidence: "local BERT-tiny judge detected prompt-injection risk",
    },
  ];
}

function emitDecision(
  policy: ContextualGuardPolicy,
  input: ContextualGuardInput,
  result: GuardResult,
): void {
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

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, Number(value.toFixed(4))));
}
