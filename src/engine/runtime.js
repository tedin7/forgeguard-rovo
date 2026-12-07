import { scanPayload } from "./scanner.js";
import { PolicyEngine } from "./policy.js";
import { AuditChain } from "./auditChain.js";

/**
 * ForgeGuard Rovo - Unified Runtime
 * Shared by Forge Rovo Actions, UI Kit 2 Resolvers, and the local preview server.
 */

export const SEED_EVENTS = [
  {
    timestamp: "2026-12-07T08:10:00.000Z",
    actor: "rovo-jsm-triage",
    projectKey: "JSM",
    actionName: "add_comment",
    decision: "ALLOW",
    riskScore: 0,
    severity: "NONE",
    ruleIds: [],
    summary: "JSM-412: Summarized customer VPN latency ticket with clean payload."
  },
  {
    timestamp: "2026-12-07T08:22:15.000Z",
    actor: "rovo-support-copilot",
    projectKey: "SEC",
    actionName: "export_issue",
    decision: "BLOCK",
    riskScore: 90,
    severity: "CRITICAL",
    ruleIds: ["FG-INJ-001", "FG-SEC-002"],
    summary: "SEC-108: Blocked prompt-injection override and masked AWS key AKIA***."
  },
  {
    timestamp: "2026-12-07T08:35:40.000Z",
    actor: "rovo-ops-bot",
    projectKey: "FIN",
    actionName: "update_issue",
    decision: "REDACT_AND_ALLOW",
    riskScore: 40,
    severity: "MEDIUM",
    ruleIds: ["FG-PII-001", "FG-PII-002"],
    summary: "FIN-204: Redacted customer email and IBAN before LLM context handoff."
  },
  {
    timestamp: "2026-12-07T08:48:10.000Z",
    actor: "rovo-admin-assistant",
    projectKey: "ITSM",
    actionName: "bulk_delete",
    decision: "REQUIRE_APPROVAL",
    riskScore: 40,
    severity: "CRITICAL",
    ruleIds: ["FG-DES-001"],
    summary: "ITSM-899: Queued destructive bulk_delete request for human security approval."
  }
];

export function createForgeGuardRuntime(initialState = {}) {
  const policyEngine = new PolicyEngine(initialState.policy || {});
  const seed = initialState.skipSeed
    ? []
    : initialState.entries || SEED_EVENTS;
  const auditChain = new AuditChain(seed);

  function inspectPayload({ payload = "", issueKey = null, projectKey = null, source = "rovo-action" } = {}) {
    return scanPayload(payload, { issueKey, projectKey, source });
  }

  function evaluateAndLog({
    projectKey = "GLOBAL",
    actionName = "unknown",
    payload = "",
    actor = "rovo-agent",
    issueKey = null
  } = {}) {
    const evaluation = policyEngine.evaluateAction({
      projectKey,
      actionName,
      payload,
      actor
    });

    const ruleIds = evaluation.scanResult.findings.map((f) => f.ruleId);
    const prefix = issueKey ? `${issueKey}: ` : "";
    const summary = `${prefix}${evaluation.decision} on ${evaluation.actionName} (${evaluation.reasons[0] || "checked"})`;

    const auditEntry = auditChain.append({
      actor: evaluation.actor,
      projectKey: evaluation.projectKey,
      actionName: evaluation.actionName,
      decision: evaluation.decision,
      riskScore: evaluation.scanResult.riskScore,
      severity: evaluation.scanResult.severity,
      ruleIds,
      summary
    });

    return {
      ...evaluation,
      auditEntry
    };
  }

  function toggleKillSwitch({ enabled, scope = "GLOBAL", reason = "", actor = "security-admin" } = {}) {
    const killSwitch = policyEngine.setKillSwitch(enabled, scope, reason);
    const auditEntry = auditChain.append({
      actor,
      projectKey: killSwitch.scope,
      actionName: "toggle_kill_switch",
      decision: killSwitch.enabled ? "KILL_SWITCH_ON" : "KILL_SWITCH_OFF",
      riskScore: killSwitch.enabled ? 100 : 0,
      severity: killSwitch.enabled ? "HIGH" : "NONE",
      ruleIds: [],
      summary: `Kill-switch ${killSwitch.enabled ? "ACTIVATED" : "DEACTIVATED"} for scope ${killSwitch.scope}${killSwitch.reason ? `: ${killSwitch.reason}` : ""}`
    });
    return { killSwitch, auditEntry };
  }

  function updatePolicy(patch = {}, actor = "security-admin") {
    const updated = policyEngine.updatePolicy(patch);
    const auditEntry = auditChain.append({
      actor,
      projectKey: "GLOBAL",
      actionName: "update_policy",
      decision: "POLICY_UPDATED",
      riskScore: 0,
      severity: "NONE",
      ruleIds: [],
      summary: `Updated policy thresholds (block=${updated.blockThreshold}, approval=${updated.approvalThreshold}, redactOnAllow=${updated.redactOnAllow}).`
    });
    return { policy: updated, auditEntry };
  }

  function verifyChain() {
    return auditChain.verify();
  }

  function getDashboardState(limit = 50) {
    const entries = auditChain.entries;
    const verification = auditChain.verify();
    const policy = policyEngine.getState();

    const stats = {
      totalEvents: entries.length,
      blockedCount: entries.filter((e) => e.decision === "BLOCK").length,
      redactedCount: entries.filter((e) => e.decision === "REDACT_AND_ALLOW").length,
      approvalRequiredCount: entries.filter((e) => e.decision === "REQUIRE_APPROVAL").length,
      allowedCount: entries.filter((e) => e.decision === "ALLOW").length
    };

    return {
      stats,
      chainStatus: verification,
      killSwitch: policy.killSwitch,
      policy,
      recentEvents: auditChain.getEntries(limit)
    };
  }

  function exportComplianceCsv() {
    return auditChain.exportCsv();
  }

  return {
    policyEngine,
    auditChain,
    inspectPayload,
    evaluateAndLog,
    toggleKillSwitch,
    updatePolicy,
    verifyChain,
    getDashboardState,
    exportComplianceCsv
  };
}
