import { canonicalJson, sha256Hex, verifyAuditChain } from "./chain.mjs";

const STANDARDS = ["ISO27001", "SOC2", "NIS2"];

function csvCell(value) {
  const text = String(value ?? "");
  return `"${text.replaceAll('"', '""')}"`;
}

function validateTimestamp(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value) || Number.isNaN(Date.parse(value))) {
    throw new TypeError("exportedAt must be an explicit UTC ISO timestamp");
  }
}

export function createComplianceBundle(entries, { exportedAt }) {
  validateTimestamp(exportedAt);
  const integrity = verifyAuditChain(entries);
  const violationsByStandard = Object.fromEntries(STANDARDS.map((standard) => [standard, []]));
  for (const entry of entries) {
    for (const violation of entry.violations) {
      for (const framework of violation.frameworks) {
        if (!violationsByStandard[framework]) violationsByStandard[framework] = [];
        violationsByStandard[framework].push({
          entryIndex: entry.index,
          issueKey: entry.issueKey,
          ruleId: violation.ruleId,
          severity: violation.severity,
          policyAction: violation.policyAction,
        });
      }
    }
  }
  const core = {
    schemaVersion: "1.0",
    exportedAt,
    entryCount: entries.length,
    verified: integrity.verified,
    chainHeadHash: integrity.chainHeadHash,
    integrityErrors: integrity.errors,
    violationsByStandard,
    entries,
  };
  const bundle = {
    ...core,
    signature: {
      algorithm: "SHA-256",
      canonicalization: "sorted-object-keys",
      digest: sha256Hex(canonicalJson(core)),
    },
  };
  return {
    json: bundle,
    csv: complianceCsv(bundle),
  };
}

export function complianceCsv(bundle) {
  const headers = [
    "entry_index", "issue_key", "occurred_at_utc", "policy_decision", "risk_score",
    "entry_sha256", "previous_sha256", "violation_rule_ids", "frameworks", "summary",
  ];
  const rows = bundle.entries.map((entry) => [
    entry.index,
    entry.issueKey,
    entry.occurredAt,
    entry.policyDecision,
    entry.riskScore,
    entry.hash,
    entry.previousHash,
    entry.violations.map((violation) => violation.ruleId).join("|"),
    [...new Set(entry.violations.flatMap((violation) => violation.frameworks))].sort().join("|"),
    entry.summary,
  ]);
  return `\uFEFF${[headers, ...rows].map((row) => row.map(csvCell).join(",")).join("\r\n")}\r\n`;
}

export function verifyComplianceBundle(bundle) {
  if (!bundle?.signature || bundle.signature.algorithm !== "SHA-256") {
    return { verified: false, errors: ["Missing SHA-256 bundle signature"] };
  }
  const { signature, ...core } = bundle;
  const errors = [];
  const expectedDigest = sha256Hex(canonicalJson(core));
  if (signature.digest !== expectedDigest) errors.push("Bundle signature mismatch");
  const chain = verifyAuditChain(bundle.entries);
  if (!chain.verified) errors.push(...chain.errors);
  if (bundle.entryCount !== bundle.entries.length) errors.push("Entry count mismatch");
  if (bundle.chainHeadHash !== chain.chainHeadHash) errors.push("Chain head mismatch");
  return { verified: errors.length === 0, errors, bundleHash: expectedDigest };
}
