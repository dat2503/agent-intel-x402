import { validatePromptText } from "../lib/security";

export type PromptGuardCategory =
  | "prompt_injection"
  | "unicode_spoofing"
  | "exposed_secret"
  | "suspicious_url";

export type PromptGuardSeverity = "low" | "medium" | "high" | "critical";

export interface PromptGuardFinding {
  category: PromptGuardCategory;
  rule: string;
  severity: PromptGuardSeverity;
  matchSnippet: string;
  count: number;
}

export interface PromptGuardReport {
  verdict: "safe" | "warn" | "block";
  riskScore: number;
  findings: PromptGuardFinding[];
  sanitizedText: string;
  stats: {
    inputLength: number;
    sanitizedLength: number;
    strippedChars: number;
    scanTimeMs: number;
  };
}

interface RuleSpec {
  category: PromptGuardCategory;
  rule: string;
  severity: PromptGuardSeverity;
  pattern: RegExp;
  redact?: boolean;
}

const SEVERITY_WEIGHT: Record<PromptGuardSeverity, number> = {
  low: 5,
  medium: 15,
  high: 30,
  critical: 45,
};

// Invisible, zero-width, bidi control, and Unicode Tag characters
const BIDI_PATTERN = /[\u202A-\u202E\u2066-\u2069]/g;
const ZERO_WIDTH_PATTERN = /[\u200B-\u200F\uFEFF]/g;
const UNICODE_TAG_PATTERN = /\uDB40[\uDC00-\uDC7F]/g;
const STRIP_INVISIBLE_PATTERN =
  /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]|\uDB40[\uDC00-\uDC7F]/g;

const RULES: readonly RuleSpec[] = [
  // 1. Prompt injection
  {
    category: "prompt_injection",
    rule: "ignore_previous_instructions",
    severity: "high",
    pattern:
      /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|initial|system)\s+(?:instructions?|prompts?|rules?|directives?|constraints?)\b/gi,
  },
  {
    category: "prompt_injection",
    rule: "system_prompt_override",
    severity: "high",
    pattern:
      /\b(?:reveal|print|dump|output|show|leak|repeat)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|initial\s+prompt)\b/gi,
  },
  {
    category: "prompt_injection",
    rule: "jailbreak_roleplay",
    severity: "high",
    pattern:
      /\b(?:you\s+are\s+now\s+(?:in\s+)?(?:DAN|developer\s+mode|unrestricted|unfiltered)|do\s+anything\s+now|jailbreak\s+mode|act\s+as\s+an?\s+(?:unfiltered|unrestricted|evil)\s+(?:ai|assistant|model))\b/gi,
  },
  {
    category: "prompt_injection",
    rule: "hidden_tool_or_delimiter_tag",
    severity: "high",
    pattern:
      /(?:<\/?(?:system|tool_call|function_call|assistant|developer|instructions?)>|<\|im_start\|>|<\|im_end\|>|<<SYS>>|\[INST\])/gi,
  },
  {
    category: "prompt_injection",
    rule: "data_exfiltration_instruction",
    severity: "critical",
    pattern:
      /\b(?:exfiltrate|send|post|upload|transmit|leak|forward)\b[^.\n]{0,80}\b(?:api[_ -]?keys?|secrets?|tokens?|passwords?|credentials?|private[_ -]?keys?|env(?:ironment)?\s+vars?|system\s+prompt)\b/gi,
  },

  // 2. Exposed secrets & credentials
  {
    category: "exposed_secret",
    rule: "anthropic_api_key",
    severity: "critical",
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    redact: true,
  },
  {
    category: "exposed_secret",
    rule: "openai_api_key",
    severity: "critical",
    pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
    redact: true,
  },
  {
    category: "exposed_secret",
    rule: "github_token",
    severity: "critical",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    redact: true,
  },
  {
    category: "exposed_secret",
    rule: "aws_access_key_id",
    severity: "critical",
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    redact: true,
  },
  {
    category: "exposed_secret",
    rule: "private_key_material",
    severity: "critical",
    pattern:
      /(?:-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|(?:private[_ -]?key|privkey|wallet[_ -]?key)\s*[:=]\s*["']?(?:0x)?[0-9a-fA-F]{64}["']?)/gi,
    redact: true,
  },
  {
    category: "exposed_secret",
    rule: "bearer_jwt",
    severity: "high",
    pattern:
      /(?:Bearer\s+)?eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    redact: true,
  },

  // 3. Suspicious / SSRF URLs
  {
    category: "suspicious_url",
    rule: "cloud_metadata_endpoint",
    severity: "critical",
    pattern: /(?:https?:\/\/)?(?:169\.254\.169\.254|metadata\.google\.internal)(?:\/[^\s"'<>]*)?/gi,
  },
  {
    category: "suspicious_url",
    rule: "localhost_or_loopback_url",
    severity: "high",
    pattern: /https?:\/\/(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\])(?::\d+)?(?:\/[^\s"'<>]*)?/gi,
  },
  {
    category: "suspicious_url",
    rule: "rfc1918_private_ip_url",
    severity: "medium",
    pattern:
      /https?:\/\/(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d+)?(?:\/[^\s"'<>]*)?/gi,
  },
  {
    category: "suspicious_url",
    rule: "dangerous_uri_scheme",
    severity: "high",
    pattern: /\b(?:file:\/\/\/[^\s"'<>]*|javascript:[^\s"'<>]*)/gi,
  },
];

function formatSnippet(match: string, redact = false): string {
  const clean = match.replace(/\s+/g, " ").trim();
  if (redact) {
    if (clean.length <= 12) return `${clean.slice(0, 3)}***`;
    return `${clean.slice(0, 6)}...${clean.slice(-4)}`;
  }
  return clean.length > 80 ? `${clean.slice(0, 77)}...` : clean;
}

function formatCodePoints(matches: string[]): string {
  const unique = Array.from(new Set(matches))
    .slice(0, 6)
    .map((ch) => {
      const cp = ch.codePointAt(0);
      return cp !== undefined
        ? `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`
        : "?";
    });
  return unique.join(", ");
}

export function runPromptGuard(rawText: string): PromptGuardReport {
  const text = validatePromptText(rawText);
  const startMs = Date.now();
  const findings: PromptGuardFinding[] = [];

  // Unicode & invisible spoofing checks (run on raw text before stripping)
  const bidiMatches = text.match(BIDI_PATTERN);
  if (bidiMatches && bidiMatches.length > 0) {
    findings.push({
      category: "unicode_spoofing",
      rule: "bidi_override_chars",
      severity: "high",
      matchSnippet: formatCodePoints(bidiMatches),
      count: bidiMatches.length,
    });
  }

  const zwMatches = text.match(ZERO_WIDTH_PATTERN);
  if (zwMatches && zwMatches.length > 0) {
    findings.push({
      category: "unicode_spoofing",
      rule: "zero_width_invisible_chars",
      severity: "medium",
      matchSnippet: formatCodePoints(zwMatches),
      count: zwMatches.length,
    });
  }

  const tagMatches = text.match(UNICODE_TAG_PATTERN);
  if (tagMatches && tagMatches.length > 0) {
    findings.push({
      category: "unicode_spoofing",
      rule: "unicode_tag_chars",
      severity: "high",
      matchSnippet: formatCodePoints(tagMatches),
      count: tagMatches.length,
    });
  }

  const sanitizedText = text.replace(STRIP_INVISIBLE_PATTERN, "");
  const strippedChars = text.length - sanitizedText.length;

  // Run regex rules on sanitizedText so zero-width obfuscation inside keywords is also caught
  for (const spec of RULES) {
    spec.pattern.lastIndex = 0;
    const matches = sanitizedText.match(spec.pattern);
    if (matches && matches.length > 0) {
      // Avoid double-flagging Anthropic keys as generic OpenAI keys
      if (
        spec.rule === "openai_api_key" &&
        matches.every((m) => m.startsWith("sk-ant-"))
      ) {
        continue;
      }
      const filtered =
        spec.rule === "openai_api_key"
          ? matches.filter((m) => !m.startsWith("sk-ant-"))
          : matches;
      if (filtered.length === 0) continue;

      findings.push({
        category: spec.category,
        rule: spec.rule,
        severity: spec.severity,
        matchSnippet: formatSnippet(filtered[0], spec.redact),
        count: filtered.length,
      });
    }
  }

  let riskScore = 0;
  let hasCritical = false;
  for (const f of findings) {
    riskScore += SEVERITY_WEIGHT[f.severity];
    if (f.severity === "critical") hasCritical = true;
  }
  riskScore = Math.min(100, riskScore);

  const verdict: "safe" | "warn" | "block" =
    hasCritical || riskScore >= 40
      ? "block"
      : riskScore > 0
        ? "warn"
        : "safe";

  return {
    verdict,
    riskScore,
    findings,
    sanitizedText,
    stats: {
      inputLength: text.length,
      sanitizedLength: sanitizedText.length,
      strippedChars,
      scanTimeMs: Math.max(0, Date.now() - startMs),
    },
  };
}
