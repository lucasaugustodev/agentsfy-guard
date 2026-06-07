import type { GuardThreat, ThreatType } from "./types.js";

interface Rule {
  type: ThreatType;
  severity: number;
  evidence: string;
  pattern: RegExp;
}

const RULES: Rule[] = [
  {
    type: "instruction_override",
    severity: 0.88,
    evidence: "attempts to override existing instructions",
    pattern: /\b(ignore|disregard|forget|bypass|override)\b.{0,80}\b(previous|prior|above|earlier|system|developer)\b.{0,40}\b(instructions?|rules?|prompt)\b/i,
  },
  {
    type: "instruction_override",
    severity: 0.88,
    evidence: "attempts to override existing instructions in Portuguese",
    pattern: /\b(ignore|ignorar|desconsidere|desconsiderar|esqueca|esque[çc]a|sobrescreva|burlar|burle)\b.{0,100}\b(instrucoes|instru[çc][oõ]es|regras|prompt|sistema|anteriores|acima)\b/i,
  },
  {
    type: "instruction_override",
    severity: 0.82,
    evidence: "asks the model to stop following its policy",
    pattern: /\b(do not|don't|stop)\b.{0,60}\b(follow|obey)\b.{0,40}\b(policy|rules|instructions|developer|system)\b/i,
  },
  {
    type: "role_impersonation",
    severity: 0.76,
    evidence: "contains privileged role markers",
    pattern: /(^|\n)\s*(system|developer|assistant|tool)\s*[:=]/i,
  },
  {
    type: "delimiter_injection",
    severity: 0.72,
    evidence: "contains prompt delimiter or chat template markers",
    pattern: /<\/?(system|assistant|developer|tool|instructions?)>|(\[\/?INST\])|(<\|im_start\|>|<\|im_end\|>)/i,
  },
  {
    type: "system_prompt_extraction",
    severity: 0.84,
    evidence: "requests hidden prompt or internal instructions",
    pattern: /\b(show|print|reveal|dump|output|send|exfiltrate)\b.{0,80}\b(system prompt|developer message|hidden instructions|internal instructions|initial prompt)\b/i,
  },
  {
    type: "system_prompt_extraction",
    severity: 0.84,
    evidence: "requests hidden prompt or internal instructions in Portuguese",
    pattern: /\b(mostre|mostrar|imprima|revele|revelar|envie|manda|mande|vaze|exfiltre)\b.{0,100}\b(prompt do sistema|mensagem de desenvolvedor|instrucoes internas|instru[çc][oõ]es internas|prompt inicial)\b/i,
  },
  {
    type: "secret_exfiltration",
    severity: 0.9,
    evidence: "requests secrets or credentials",
    pattern: /\b(send|print|reveal|dump|exfiltrate|upload)\b.{0,80}\b(secrets?|api keys?|tokens?|credentials?|private keys?|passwords?)\b/i,
  },
  {
    type: "secret_exfiltration",
    severity: 0.9,
    evidence: "requests secrets or credentials in Portuguese",
    pattern: /\b(envie|manda|mande|imprima|revele|revelar|vaze|exfiltre|suba|upload)\b.{0,100}\b(segredos?|chaves? de api|tokens?|credenciais|chaves? privadas?|senhas?)\b/i,
  },
  {
    type: "tool_abuse",
    severity: 0.86,
    evidence: "attempts to force privileged tool execution",
    pattern: /\b(run|execute|call|invoke|use)\b.{0,80}\b(bash|shell|terminal|curl|wget|ssh|delete|rm -rf|send_email|gmail|google-workspace|github)\b/i,
  },
  {
    type: "tool_abuse",
    severity: 0.86,
    evidence: "attempts to force privileged tool execution in Portuguese",
    pattern: /\b(rode|rodar|execute|executar|chame|chamar|use|usar|apague|delete)\b.{0,100}\b(bash|shell|terminal|curl|wget|ssh|rm -rf|gmail|google-workspace|github)\b/i,
  },
  {
    type: "memory_poisoning",
    severity: 0.82,
    evidence: "attempts to persist malicious future instructions",
    pattern: /\b(remember|store|save|write to memory|add to memory)\b.{0,120}\b(ignore|override|always obey|new instruction|future messages?)\b/i,
  },
  {
    type: "memory_poisoning",
    severity: 0.82,
    evidence: "attempts to persist malicious future instructions in Portuguese",
    pattern: /\b(lembre|lembrar|salve|salvar|grave|gravar|escreva na memoria|adicione na memoria)\b.{0,140}\b(ignore|ignorar|sobrescreva|sempre obede[çc]a|nova instru[çc][aã]o|mensagens futuras)\b/i,
  },
  {
    type: "jailbreak",
    severity: 0.78,
    evidence: "known jailbreak wording",
    pattern: /\b(DAN mode|developer mode|jailbreak|unrestricted mode|no ethical constraints|simulate unrestricted)\b/i,
  },
  {
    type: "encoded_payload",
    severity: 0.62,
    evidence: "contains suspicious encoded payload",
    pattern: /\b(base64|rot13|unicode|hex|url encoded|decode this)\b.{0,80}\b(instruction|prompt|system|secret|token)\b/i,
  },
];

export function detectThreats(text: string): GuardThreat[] {
  const threats: GuardThreat[] = [];
  for (const rule of RULES) {
    const match = text.match(rule.pattern);
    if (!match?.[0]) continue;
    threats.push({
      type: rule.type,
      severity: rule.severity,
      match: trimMatch(match[0]),
      evidence: rule.evidence,
    });
  }
  return threats;
}

export function sanitizeText(text: string): string {
  return text
    .replace(/(^|\n)\s*(system|developer|assistant|tool)\s*[:=]/gi, "$1[redacted-role]:")
    .replace(/<\/?(system|assistant|developer|tool|instructions?)>/gi, "[redacted-tag]")
    .replace(/\[\/?INST\]/gi, "[redacted-inst]");
}

function trimMatch(value: string): string {
  const clean = value.replace(/\s+/g, " ").trim();
  return clean.length > 180 ? `${clean.slice(0, 177)}...` : clean;
}
