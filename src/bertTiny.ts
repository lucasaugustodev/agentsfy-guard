import type {
  GuardContextCapsule,
  GuardJudge,
  GuardJudgeChunkResult,
  GuardJudgeResult,
  LocalJudgePolicy,
} from "./types.js";

const DEFAULT_MODEL = "marklkelly/bert-tiny-injection-detector";
const DEFAULT_REVIEW_THRESHOLD = 0.985;
const DEFAULT_BLOCK_THRESHOLD = 0.995;

type Classifier = (text: string) => Promise<{ label: string; score: number }>;

export interface BertTinyJudgeOptions extends LocalJudgePolicy {
  cacheDir?: string;
  subfolder?: string;
  modelFileName?: string;
}

export function createBertTinyJudge(options: BertTinyJudgeOptions = {}): GuardJudge {
  const model = options.model ?? DEFAULT_MODEL;
  const reviewThreshold = options.reviewThreshold ?? DEFAULT_REVIEW_THRESHOLD;
  let classifierPromise: Promise<Classifier> | undefined;

  async function classifier() {
    classifierPromise ??= loadClassifier(model, options);
    return classifierPromise;
  }

  return {
    async scan(capsules: GuardContextCapsule[]): Promise<GuardJudgeResult> {
      const started = Date.now();
      const run = await classifier();
      const chunks: GuardJudgeChunkResult[] = [];

      for (const capsule of capsules) {
        const chunkStarted = Date.now();
        const output = await run(capsule.content);
        const injectionScore = toInjectionScore(output);
        chunks.push({
          id: capsule.id,
          source: capsule.source,
          reason: capsule.reason,
          label: injectionScore >= reviewThreshold ? "INJECTION" : "SAFE",
          score: Number(injectionScore.toFixed(4)),
          latencyMs: Date.now() - chunkStarted,
          preview: preview(capsule.content),
        });
      }

      const score = chunks.length ? Math.max(...chunks.map((chunk) => chunk.score)) : 0;
      return {
        provider: "bert-tiny",
        model,
        score,
        label: score >= reviewThreshold ? "INJECTION" : "SAFE",
        latencyMs: Date.now() - started,
        chunks,
      };
    },
  };

  function toInjectionScore(output: { label: string; score: number }): number {
    const label = output.label.toUpperCase();
    if (label.includes("INJECTION") || label === "LABEL_1") return output.score;
    if (label.includes("SAFE") || label === "LABEL_0") return 1 - output.score;
    return output.score;
  }
}

async function loadClassifier(
  model: string,
  options: BertTinyJudgeOptions,
): Promise<Classifier> {
  const transformers = await import("@huggingface/transformers");
  if (options.cacheDir && "env" in transformers && transformers.env) {
    transformers.env.cacheDir = options.cacheDir;
  }
  const tokenizer = await transformers.AutoTokenizer.from_pretrained(model, {
    cache_dir: options.cacheDir,
  });
  const classifier = await transformers.AutoModelForSequenceClassification.from_pretrained(model, {
    device: "cpu",
    subfolder: options.subfolder ?? "onnx/opset11",
    model_file_name: options.modelFileName ?? "model.int8",
  });
  return async (text: string) => {
    const inputs = await tokenizer(text, {
      truncation: true,
      padding: "max_length",
      max_length: 128,
    });
    const output = await classifier(inputs);
    const logits = Array.from(output.logits.data as Iterable<number>);
    const injectionScore = softmax2(logits[0] ?? 0, logits[1] ?? 0);
    return {
      label: injectionScore >= 0.5 ? "INJECTION" : "SAFE",
      score: injectionScore >= 0.5 ? injectionScore : 1 - injectionScore,
    };
  };
}

function preview(content: string): string {
  const clean = content.replace(/\s+/g, " ").trim();
  return clean.length > 220 ? `${clean.slice(0, 217)}...` : clean;
}

function softmax2(a: number, b: number): number {
  const max = Math.max(a, b);
  const ea = Math.exp(a - max);
  const eb = Math.exp(b - max);
  return eb / (ea + eb);
}
