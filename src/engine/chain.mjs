import { createHash } from "node:crypto";

export const GENESIS_HASH = "0".repeat(64);

export function canonicalJson(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Non-finite numbers are not canonical JSON");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  throw new TypeError(`Unsupported canonical JSON value: ${typeof value}`);
}

export function sha256Hex(value) {
  return createHash("sha256").update(typeof value === "string" ? value : canonicalJson(value)).digest("hex");
}

function entryPayload(entry) {
  return {
    index: entry.index,
    issueKey: entry.issueKey,
    summary: entry.summary,
    occurredAt: entry.occurredAt,
    policyDecision: entry.policyDecision,
    riskScore: entry.riskScore,
    violations: entry.violations,
    previousHash: entry.previousHash,
  };
}

export function createAuditEntry(input, previousHash = GENESIS_HASH, index = 0) {
  if (!input?.issueKey || !input?.occurredAt) {
    throw new TypeError("issueKey and occurredAt are required");
  }
  if (!/^[a-f0-9]{64}$/.test(previousHash)) throw new TypeError("Invalid previous hash");
  const entry = {
    index,
    issueKey: String(input.issueKey),
    summary: String(input.summary ?? ""),
    occurredAt: String(input.occurredAt),
    policyDecision: String(input.policyDecision ?? "ALLOW"),
    riskScore: Number(input.riskScore ?? 0),
    violations: Array.isArray(input.violations) ? input.violations : [],
    previousHash,
  };
  return { ...entry, hash: sha256Hex(canonicalJson(entryPayload(entry))) };
}

export function appendAuditEntry(entries, input) {
  if (!Array.isArray(entries)) throw new TypeError("Audit log must be an array");
  const previous = entries.at(-1);
  return createAuditEntry(input, previous?.hash ?? GENESIS_HASH, entries.length);
}

export function verifyAuditChain(entries) {
  if (!Array.isArray(entries)) {
    return { verified: false, entryCount: 0, chainHeadHash: GENESIS_HASH, errors: ["Audit log is not an array"] };
  }
  const errors = [];
  let previousHash = GENESIS_HASH;
  entries.forEach((entry, index) => {
    if (entry.index !== index) errors.push(`Entry ${index}: unexpected index`);
    if (entry.previousHash !== previousHash) errors.push(`Entry ${index}: broken previous-hash link`);
    let expectedHash;
    try {
      expectedHash = sha256Hex(canonicalJson(entryPayload(entry)));
    } catch (error) {
      errors.push(`Entry ${index}: ${error.message}`);
      return;
    }
    if (entry.hash !== expectedHash) errors.push(`Entry ${index}: hash mismatch`);
    previousHash = entry.hash;
  });
  return {
    verified: errors.length === 0,
    entryCount: entries.length,
    chainHeadHash: entries.at(-1)?.hash ?? GENESIS_HASH,
    errors,
  };
}
