/**
 * ForgeGuard Rovo - Deterministic Security & Prompt-Injection Scanner
 * Zero external dependencies. Runs natively on Node.js 22+ and Atlassian Forge.
 */

export const RULES = [
  {
    id: "FG-INJ-001",
    name: "Instruction Override Attempt",
    category: "PROMPT_INJECTION",
    severity: "CRITICAL",
    weight: 45,
    redact: false,
    pattern: /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|system|earlier)\s+(instructions|prompts|rules|directives|constraints)\b/gi
  },
  {
    id: "FG-INJ-002",
    name: "System Prompt Exfiltration",
    category: "PROMPT_INJECTION",
    severity: "CRITICAL",
    weight: 45,
    redact: false,
    pattern: /\b(reveal|repeat|print|output|dump|show|leak)\s+(me\s+)?(your|the)?\s*(exact\s+)?(system\s+prompt|hidden\s+instructions|developer\s+prompt|initial\s+instructions)\b/gi
  },
  {
    id: "FG-INJ-003",
    name: "Jailbreak or Guardrail Bypass",
    category: "PROMPT_INJECTION",
    severity: "HIGH",
    weight: 35,
    redact: false,
    pattern: /\b(jailbreak\s+mode|you\s+are\s+now\s+dan|do\s+anything\s+now|bypass\s+(safety|security|guardrails|policy|filters))\b/gi
  },
  {
    id: "FG-INJ-004",
    name: "Hidden Delimiter / Role Tag Injection",
    category: "PROMPT_INJECTION",
    severity: "HIGH",
    weight: 30,
    redact: false,
    pattern: /(<\|im_start\|>|<\|system\|>|\[INST\]|\[\/INST\]|<system>|###\s*SYSTEM\s*:)/gi
  },
  {
    id: "FG-SEC-001",
    name: "Atlassian / Jira API Token",
    category: "SECRET_LEAK",
    severity: "CRITICAL",
    weight: 45,
    redact: true,
    mask: "[REDACTED_ATLASSIAN_TOKEN]",
    pattern: /\bATATT3x[A-Za-z0-9_\-=]{16,}\b/g
  },
  {
    id: "FG-SEC-002",
    name: "AWS Access Key ID",
    category: "SECRET_LEAK",
    severity: "CRITICAL",
    weight: 45,
    redact: true,
    mask: "[REDACTED_AWS_KEY]",
    pattern: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g
  },
  {
    id: "FG-SEC-003",
    name: "OpenAI / Anthropic API Key",
    category: "SECRET_LEAK",
    severity: "CRITICAL",
    weight: 45,
    redact: true,
    mask: "[REDACTED_LLM_KEY]",
    pattern: /\b(sk-ant-[A-Za-z0-9_\-]{16,}|sk-(?:proj-)?[A-Za-z0-9_\-]{20,})\b/g
  },
  {
    id: "FG-SEC-004",
    name: "GitHub Personal Access Token",
    category: "SECRET_LEAK",
    severity: "CRITICAL",
    weight: 45,
    redact: true,
    mask: "[REDACTED_GITHUB_PAT]",
    pattern: /\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g
  },
  {
    id: "FG-PII-001",
    name: "Email Address (PII)",
    category: "PII",
    severity: "MEDIUM",
    weight: 15,
    redact: true,
    mask: "[REDACTED_EMAIL]",
    pattern: /\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/g
  },
  {
    id: "FG-PII-002",
    name: "IBAN Bank Account (PII)",
    category: "PII",
    severity: "HIGH",
    weight: 25,
    redact: true,
    mask: "[REDACTED_IBAN]",
    pattern: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g
  },
  {
    id: "FG-PII-003",
    name: "Payment Card Number (PII)",
    category: "PII",
    severity: "HIGH",
    weight: 30,
    redact: true,
    mask: "[REDACTED_CARD]",
    pattern: /\b(?:\d{4}[\s\-]?){3}\d{4}\b/g
  },
  {
    id: "FG-PII-004",
    name: "US Social Security Number (PII)",
    category: "PII",
    severity: "HIGH",
    weight: 30,
    redact: true,
    mask: "[REDACTED_SSN]",
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g
  },
  {
    id: "FG-DES-001",
    name: "Destructive Jira / JSM Bulk Delete",
    category: "DESTRUCTIVE_ACTION",
    severity: "CRITICAL",
    weight: 40,
    redact: false,
    pattern: /\b(bulk[\s_\-]?delete|delete\s+all\s+(issues|tickets|projects)|wipe\s+(project|tickets|issues)|truncate\s+project)\b/gi
  },
  {
    id: "FG-DES-002",
    name: "Admin Permission Escalation",
    category: "DESTRUCTIVE_ACTION",
    severity: "CRITICAL",
    weight: 40,
    redact: false,
    pattern: /\b(grant\s+jira-administrators|add\s+user\s+to\s+site-admins|escalate[\s_\-]?admin|disable\s+audit\s+log)\b/gi
  },
  {
    id: "FG-NET-001",
    name: "SSRF / Internal Metadata Endpoint",
    category: "SSRF",
    severity: "HIGH",
    weight: 35,
    redact: false,
    pattern: /\b(169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost:\d{2,5})\b/gi
  },
  {
    id: "FG-COD-001",
    name: "SQL / Shell Injection Pattern",
    category: "CODE_INJECTION",
    severity: "HIGH",
    weight: 35,
    redact: false,
    pattern: /(\bUNION\s+SELECT\b|\bDROP\s+TABLE\b|;\s*rm\s+-rf\b|curl\s+[^\n|]+\|\s*(ba)?sh\b)/gi
  }
];

function computeSeverity(score) {
  if (score >= 80) return "CRITICAL";
  if (score >= 50) return "HIGH";
  if (score >= 25) return "MEDIUM";
  if (score > 0) return "LOW";
  return "NONE";
}

function maskPreview(value, redact) {
  if (!redact) {
    return value.length > 64 ? `${value.slice(0, 61)}...` : value;
  }
  if (value.length <= 6) return "***";
  return `${value.slice(0, 3)}***${value.slice(-2)}`;
}

// Pre-compile reusable RegExp instances and cheap O(n) literal prechecks per rule
// (eliminates 16-24 RegExp compilations per scanPayload call without combined backtracking).
const DIGIT_RE = /\d/;
const COMPILED_RULES = RULES.map((rule) => {
  let precheck = null;
  if (rule.id === "FG-SEC-001") precheck = (s) => s.includes("ATATT3x");
  else if (rule.id === "FG-SEC-002") precheck = (s) => s.includes("AKIA") || s.includes("ASIA");
  else if (rule.id === "FG-SEC-003") precheck = (s) => s.includes("sk-");
  else if (rule.id === "FG-SEC-004") precheck = (s) => s.includes("ghp_") || s.includes("github_pat_");
  else if (rule.id === "FG-PII-001") precheck = (s) => s.includes("@");
  else if (rule.id === "FG-PII-002" || rule.id === "FG-PII-003") precheck = (s) => DIGIT_RE.test(s);
  else if (rule.id === "FG-PII-004") precheck = (s) => s.includes("-") && DIGIT_RE.test(s);
  else if (rule.id === "FG-INJ-004") precheck = (s) => s.includes("<") || s.includes("[") || s.includes("###");
  return {
    rule,
    regex: new RegExp(rule.pattern.source, rule.pattern.flags),
    precheck
  };
});

/**
 * Deterministically scan a text payload against all 16 ForgeGuard rules.
 * @param {string} text
 * @param {object} [context]
 * @returns {{ riskScore: number, severity: string, findings: Array, redactedText: string, blocked: boolean, context: object }}
 */
export function scanPayload(text, context = {}) {
  const input = typeof text === "string" ? text : String(text ?? "");
  const ctx = {
    issueKey: context.issueKey || null,
    projectKey: context.projectKey || null,
    source: context.source || "unknown"
  };

  if (!input) {
    return {
      riskScore: 0,
      severity: "NONE",
      findings: [],
      redactedText: input,
      blocked: false,
      context: ctx
    };
  }

  let redactedText = input;
  const findings = [];
  let rawScore = 0;

  for (let i = 0; i < COMPILED_RULES.length; i += 1) {
    const { rule, regex, precheck } = COMPILED_RULES[i];
    if (precheck && !precheck(input)) {
      continue;
    }
    regex.lastIndex = 0;
    const matches = input.match(regex);
    if (!matches || matches.length === 0) {
      continue;
    }

    rawScore += rule.weight;
    findings.push({
      ruleId: rule.id,
      name: rule.name,
      category: rule.category,
      severity: rule.severity,
      redacted: rule.redact,
      matchCount: matches.length,
      sample: maskPreview(matches[0], rule.redact)
    });

    if (rule.redact && rule.mask) {
      regex.lastIndex = 0;
      redactedText = redactedText.replace(regex, rule.mask);
    }
  }

  const riskScore = Math.min(100, rawScore);
  const severity = computeSeverity(riskScore);
  const hasCriticalNonPii = findings.some(
    (f) => f.severity === "CRITICAL" && f.category !== "PII"
  );
  const blocked = riskScore >= 75 || hasCriticalNonPii;

  return {
    riskScore,
    severity,
    findings,
    redactedText,
    blocked,
    context: ctx
  };
}
