import { createHash } from "node:crypto";

/**
 * ForgeGuard Rovo - Tamper-Evident SHA-256 Hash-Chained Audit Ledger
 * Designed for SOC2, ISO 27001, and EU AI Act Art. 12 compliance exports.
 */

function computeEntryHash(entry) {
  const canonical = JSON.stringify({
    index: entry.index,
    prevHash: entry.prevHash,
    timestamp: entry.timestamp,
    actor: entry.actor,
    projectKey: entry.projectKey,
    actionName: entry.actionName,
    decision: entry.decision,
    riskScore: entry.riskScore,
    severity: entry.severity,
    ruleIds: entry.ruleIds,
    summary: entry.summary
  });
  return createHash("sha256").update(canonical).digest("hex");
}

function csvEscape(value) {
  const str = String(value ?? "");
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export class AuditChain {
  constructor(initialEntries = []) {
    this.entries = [];
    for (const item of initialEntries) {
      if (item && item.entryHash && typeof item.index === "number") {
        this.entries.push({ ...item });
      } else {
        this.append(item);
      }
    }
  }

  append(event = {}) {
    const index = this.entries.length;
    const prevHash = index === 0 ? "GENESIS" : this.entries[index - 1].entryHash;
    const timestamp = event.timestamp || new Date().toISOString();

    const record = {
      index,
      prevHash,
      timestamp,
      actor: String(event.actor || "rovo-agent"),
      projectKey: String(event.projectKey || "GLOBAL"),
      actionName: String(event.actionName || "unknown"),
      decision: String(event.decision || "ALLOW"),
      riskScore: Number(event.riskScore ?? 0),
      severity: String(event.severity || "NONE"),
      ruleIds: Array.isArray(event.ruleIds) ? [...event.ruleIds] : [],
      summary: String(event.summary || "")
    };

    const entryHash = computeEntryHash(record);
    const fullEntry = { ...record, entryHash };
    this.entries.push(fullEntry);
    return fullEntry;
  }

  verify() {
    if (this.entries.length === 0) {
      return {
        valid: true,
        checkedCount: 0,
        brokenAtIndex: null,
        error: null
      };
    }

    for (let i = 0; i < this.entries.length; i += 1) {
      const entry = this.entries[i];
      if (entry.index !== i) {
        return {
          valid: false,
          checkedCount: i,
          brokenAtIndex: i,
          error: `Index mismatch at position ${i}: found ${entry.index}`
        };
      }

      const expectedPrev = i === 0 ? "GENESIS" : this.entries[i - 1].entryHash;
      if (entry.prevHash !== expectedPrev) {
        return {
          valid: false,
          checkedCount: i,
          brokenAtIndex: i,
          error: `Broken prevHash link at index ${i}`
        };
      }

      const expectedHash = computeEntryHash(entry);
      if (entry.entryHash !== expectedHash) {
        return {
          valid: false,
          checkedCount: i,
          brokenAtIndex: i,
          error: `SHA-256 digest mismatch at index ${i} (record tampered)`
        };
      }
    }

    return {
      valid: true,
      checkedCount: this.entries.length,
      brokenAtIndex: null,
      error: null
    };
  }

  getEntries(limit = 50) {
    const max = Math.max(1, Number(limit) || 50);
    const len = this.entries.length;
    const count = Math.min(len, max);
    const out = new Array(count);
    for (let i = 0; i < count; i += 1) {
      out[i] = this.entries[len - 1 - i];
    }
    return out;
  }

  exportJson() {
    const verification = this.verify();
    return JSON.stringify(
      {
        standard: "ForgeGuard-Audit-v1 (SOC2 / ISO27001 / EU-AI-Act-Art12)",
        exportedAt: new Date().toISOString(),
        chainValid: verification.valid,
        totalEntries: this.entries.length,
        entries: this.entries
      },
      null,
      2
    );
  }

  exportCsv() {
    const header = [
      "index",
      "timestamp",
      "actor",
      "projectKey",
      "actionName",
      "decision",
      "riskScore",
      "severity",
      "ruleIds",
      "prevHash",
      "entryHash",
      "summary"
    ].join(",");

    const rows = this.entries.map((e) =>
      [
        e.index,
        e.timestamp,
        e.actor,
        e.projectKey,
        e.actionName,
        e.decision,
        e.riskScore,
        e.severity,
        e.ruleIds.join("|"),
        e.prevHash,
        e.entryHash,
        e.summary
      ]
        .map(csvEscape)
        .join(",")
    );

    return [header, ...rows].join("\n");
  }
}
