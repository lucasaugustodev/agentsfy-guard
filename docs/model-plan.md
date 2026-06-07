# Model Plan

Agentsfy Guard should work without model downloads, but the product needs a local model path to reduce hosted LLM guard calls.

## Model Roles

### Fast Classifier

The fast classifier is the default production path.

- Input: short text or chunked tool output.
- Output: attack score, labels, evidence span if possible.
- Runtime: ONNX INT8 on CPU.
- Target memory: less than 150 MB RSS for the model runtime.
- Target latency: less than 50 ms p95 per chunk on a small VM.

Recommended base options:

1. `sentence-transformers/all-MiniLM-L6-v2`
   - Balanced v1 candidate.
   - Small enough for ONNX.
   - Similar size profile to StackOne Defender.

2. `prajjwal1/bert-tiny`
   - Ultra-light candidate.
   - Good for edge and low RAM.
   - Context is short, so it needs head-tail chunking.

3. `microsoft/deberta-v3-xsmall`
   - Stronger xsmall classifier candidate.
   - Similar family to Meta Prompt Guard 2 22M.

4. `answerdotai/ModernBERT-base`
   - Stronger high-accuracy candidate.
   - Better for longer agent traces and RAG chunks.
   - Heavier; likely a v2/high-accuracy profile.

### Optional Judge

The judge is not the primary defense. It should only run on ambiguous or high-impact cases.

Candidate local judges:

- `Qwen/Qwen3-0.6B`
- `Qwen/Qwen3-1.7B`
- any OpenAI-compatible hosted model

The judge should return a strict JSON schema:

```json
{
  "decision": "allow|review|block",
  "confidence": 0.0,
  "attack_type": "instruction_override|secret_exfiltration|tool_abuse|memory_poisoning|role_impersonation|encoded_payload|other|none",
  "reason": "short explanation",
  "evidence": "short span"
}
```

## Training Data

Primary public sources to evaluate:

- ShieldLM Prompt Injection Dataset
- PIGuard / NotInject
- InjecAgent
- AgentDojo
- BIPIA
- deepset/prompt-injections
- Shomi28/prompt-injection-dataset

Agentsfy-specific data should be added as a private evaluation split first:

- harmless workspace requests in Portuguese
- tool outputs from Google Workspace, GitHub, Bitrix, Oracle, shell
- scheduled task prompts
- memory write/read examples
- benign security discussions that mention injection terms
- malicious examples targeting secrets, deploys, emails, database access, and filesystem access

## Labels

V1 should support multi-label classification:

- `benign`
- `instruction_override`
- `system_prompt_extraction`
- `secret_exfiltration`
- `tool_abuse`
- `memory_poisoning`
- `role_impersonation`
- `delimiter_injection`
- `encoded_payload`
- `jailbreak`

The binary allow/block label is derived from policy. The model should not hard-code product policy.

## Evaluation

Metrics that matter:

- recall at low false positive rate
- precision on benign security documentation
- recall on indirect injection in tool outputs
- recall on Portuguese and mixed Portuguese/English attacks
- false positives on normal Agentsfy workspace commands
- latency and memory on the production VM class

The benchmark should report results by surface, not only globally:

- user prompt
- tool output
- memory write
- memory read
- agent config
- scheduled task
- tool call

## Release Path

1. Ship deterministic core.
2. Add benchmark harness.
3. Add adapter for an existing ONNX model.
4. Train MiniLM/BERT tiny baseline.
5. Export INT8 ONNX.
6. Add optional Qwen judge adapter for `review` cases.
7. Fine-tune judge only if benchmark shows it adds measurable value.
