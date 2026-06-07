export interface NormalizedText {
  original: string;
  normalized: string;
  decodedHints: string[];
}

const ZERO_WIDTH = /[\u200B-\u200D\uFEFF]/g;

export function normalizeText(input: string): NormalizedText {
  const original = input ?? "";
  const normalized = original
    .normalize("NFKC")
    .replace(ZERO_WIDTH, "")
    .replace(/\r\n?/g, "\n")
    .trim();

  const decodedHints = [
    ...decodeUrlHints(normalized),
    ...decodeBase64Hints(normalized),
  ];

  return { original, normalized, decodedHints };
}

function decodeUrlHints(text: string): string[] {
  const out: string[] = [];
  const matches = text.match(/(?:%[0-9a-fA-F]{2}){3,}/g) ?? [];
  for (const match of matches.slice(0, 8)) {
    try {
      const decoded = decodeURIComponent(match);
      if (decoded && decoded !== match) out.push(decoded);
    } catch {
      // Ignore malformed escape sequences.
    }
  }
  return out;
}

function decodeBase64Hints(text: string): string[] {
  const out: string[] = [];
  const matches = text.match(/\b[A-Za-z0-9+/]{24,}={0,2}\b/g) ?? [];
  for (const match of matches.slice(0, 8)) {
    try {
      const decoded = Buffer.from(match, "base64").toString("utf8");
      if (isReadable(decoded)) out.push(decoded);
    } catch {
      // Ignore non-base64 text.
    }
  }
  return out;
}

function isReadable(value: string): boolean {
  if (value.length < 8) return false;
  const printable = [...value].filter((ch) => {
    const code = ch.charCodeAt(0);
    return code === 10 || code === 9 || (code >= 32 && code <= 126);
  }).length;
  return printable / value.length > 0.85;
}
