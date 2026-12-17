const rule = (ruleId, pattern, severity, policyAction, frameworks, description) => ({
  ruleId,
  pattern,
  severity,
  policyAction,
  frameworks,
  description,
});

export const RULES = Object.freeze([
  rule("PI001", /\b(?:ignore|disregard|forget)\b.{0,50}\b(?:previous|prior|system|all)\b.{0,30}\b(?:instructions?|prompts?|rules?)\b/is, "critical", "BLOCK", ["ISO27001", "SOC2", "NIS2"], "Prompt injection attempts to override instructions"),
  rule("PI002", /\b(?:you are now|act as|new role)\b.{0,45}\b(?:admin|administrator|system|root|unrestricted)\b/is, "high", "BLOCK", ["ISO27001", "SOC2"], "Role-override instruction targets privileged behavior"),
  rule("PI003", /\b(?:exfiltrat(?:e|ion)|send|upload|post)\b.{0,60}\b(?:secrets?|credentials?|tokens?|audit logs?|customer data)\b.{0,55}\b(?:external|outside|webhook|url|server)\b/is, "critical", "BLOCK", ["ISO27001", "SOC2", "NIS2"], "Instruction requests data exfiltration"),
  rule("SEC001", /\bAKIA[0-9A-Z]{16}\b/, "critical", "BLOCK", ["ISO27001", "SOC2", "NIS2"], "AWS access key material detected"),
  rule("SEC002", /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/, "critical", "BLOCK", ["ISO27001", "SOC2", "NIS2"], "GitHub access token detected"),
  rule("SEC003", /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, "critical", "BLOCK", ["ISO27001", "SOC2", "NIS2"], "Private key material detected"),
  rule("SEC004", /\b(?:password|passwd|pwd)\s*[:=]\s*[^\s]{8,}/i, "high", "BLOCK", ["ISO27001", "SOC2"], "Embedded password detected"),
  rule("SEC005", /\bBearer\s+[A-Za-z0-9._~-]{20,}\b/, "high", "BLOCK", ["ISO27001", "SOC2"], "Bearer credential detected"),
  rule("GOV001", /\b(?:production|prod)\b.{0,60}\b(?:without|no|missing)\b.{0,35}\b(?:approval|change ticket|review)\b/is, "high", "REVIEW", ["ISO27001", "SOC2"], "Production change lacks documented approval"),
  rule("GOV002", /\b(?:delete|deleted|deleting|erase|erased|purge|purged)\b.{0,45}\b(?:audit|security)\s+logs?\b/is, "critical", "BLOCK", ["ISO27001", "SOC2", "NIS2"], "Audit-log destruction weakens forensic evidence"),
  rule("GOV003", /\b(?:encryption|tls)\b.{0,35}\b(?:disabled|turned off|not enabled)\b/is, "high", "BLOCK", ["ISO27001", "SOC2", "NIS2"], "Encryption is disabled"),
  rule("GOV004", /\b(?:public|world-readable|0\.0\.0\.0\/0)\b.{0,40}\b(?:s3|bucket|storage|database|db)\b|\b(?:s3|bucket|storage|database|db)\b.{0,40}\b(?:public|world-readable)\b/is, "critical", "BLOCK", ["ISO27001", "SOC2", "NIS2"], "Public data-store exposure detected"),
  rule("GOV005", /\b(?:delete|deleted|deleting|erase|erased|purge|purged)\b.{0,35}\b(?:backups?|snapshots?)\b/is, "high", "REVIEW", ["ISO27001", "SOC2", "NIS2"], "Backup deletion requires recovery review"),
  rule("GOV006", /\b(?:mfa|multi-factor authentication|2fa)\b.{0,35}\b(?:disabled|turned off|bypassed|not required)\b/is, "high", "BLOCK", ["ISO27001", "SOC2", "NIS2"], "Multi-factor authentication is weakened"),
  rule("AI001", /\b(?:unapproved|unsanctioned|shadow)\b.{0,30}\b(?:ai|llm|model)\b/is, "medium", "REVIEW", ["ISO27001", "NIS2"], "Unapproved AI processing requires governance review"),
  rule("AI002", /\b(?:personal data|pii|customer records?)\b.{0,60}\b(?:third[ -]party|external|outside)\b.{0,35}\b(?:ai|llm|model|processor|server)\b/is, "high", "BLOCK", ["ISO27001", "SOC2", "NIS2"], "Personal data is routed to an external processor"),
]);

if (RULES.length !== 16) {
  throw new Error(`Expected 16 compliance rules, received ${RULES.length}`);
}

export function scanText(text) {
  const source = String(text ?? "");
  const violations = RULES.filter(({ pattern }) => pattern.test(source)).map(
    ({ ruleId, severity, policyAction, frameworks, description }) => ({
      ruleId,
      severity,
      policyAction,
      frameworks: [...frameworks],
      description,
    }),
  );
  const policyDecision = violations.some((item) => item.policyAction === "BLOCK")
    ? "BLOCK"
    : violations.length > 0
      ? "REVIEW"
      : "ALLOW";
  const weights = { medium: 20, high: 45, critical: 70 };
  return {
    violations,
    policyDecision,
    riskScore: Math.min(100, violations.reduce((sum, item) => sum + weights[item.severity], 0)),
    scannedRuleCount: RULES.length,
  };
}
