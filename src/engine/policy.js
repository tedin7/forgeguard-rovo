import { scanPayload } from "./scanner.js";

/**
 * ForgeGuard Rovo - Policy-as-Code Evaluation Engine & Emergency Kill-Switch
 */

export const DEFAULT_POLICY = {
  blockThreshold: 75,
  approvalThreshold: 40,
  redactOnAllow: true,
  readOnlyActions: [
    "inspect_payload",
    "verify_audit_chain",
    "get_issue",
    "search_issues",
    "read_audit_log"
  ],
  highRiskActions: [
    "delete_issue",
    "bulk_delete",
    "bulk_assign",
    "grant_admin",
    "export_all_data",
    "transition_to_prod"
  ],
  blockedActions: [
    "wipe_project",
    "escalate_admin"
  ],
  killSwitch: {
    enabled: false,
    scope: "GLOBAL",
    reason: "",
    updatedAt: null
  }
};

export class PolicyEngine {
  constructor(initialPolicy = {}) {
    this.policy = {
      ...DEFAULT_POLICY,
      ...initialPolicy,
      readOnlyActions: [...(initialPolicy.readOnlyActions || DEFAULT_POLICY.readOnlyActions)],
      highRiskActions: [...(initialPolicy.highRiskActions || DEFAULT_POLICY.highRiskActions)],
      blockedActions: [...(initialPolicy.blockedActions || DEFAULT_POLICY.blockedActions)],
      killSwitch: {
        ...DEFAULT_POLICY.killSwitch,
        ...(initialPolicy.killSwitch || {})
      }
    };
  }

  isKillSwitchActiveFor(projectKey = "GLOBAL") {
    const ks = this.policy.killSwitch;
    if (!ks.enabled) return false;
    if (ks.scope === "GLOBAL") return true;
    return String(ks.scope).toUpperCase() === String(projectKey).toUpperCase();
  }

  evaluateAction({
    projectKey = "GLOBAL",
    actionName = "unknown",
    payload = "",
    actor = "rovo-agent"
  } = {}) {
    const normalizedAction = String(actionName || "unknown").trim();
    const normalizedProject = String(projectKey || "GLOBAL").trim().toUpperCase();
    const scanResult = scanPayload(payload, {
      projectKey: normalizedProject,
      source: normalizedAction
    });

    const isReadOnly = this.policy.readOnlyActions.includes(normalizedAction);
    const killSwitchActive = this.isKillSwitchActiveFor(normalizedProject);
    const reasons = [];

    if (killSwitchActive && !isReadOnly) {
      reasons.push(
        `Emergency kill-switch is active for scope ${this.policy.killSwitch.scope}` +
          (this.policy.killSwitch.reason ? `: ${this.policy.killSwitch.reason}` : "")
      );
      return {
        decision: "BLOCK",
        reasons,
        scanResult,
        killSwitchActive: true,
        projectKey: normalizedProject,
        actionName: normalizedAction,
        actor,
        evaluatedAt: new Date().toISOString()
      };
    }

    if (this.policy.blockedActions.includes(normalizedAction)) {
      reasons.push(`Action '${normalizedAction}' is explicitly blocked by policy.`);
      return {
        decision: "BLOCK",
        reasons,
        scanResult,
        killSwitchActive,
        projectKey: normalizedProject,
        actionName: normalizedAction,
        actor,
        evaluatedAt: new Date().toISOString()
      };
    }

    if (scanResult.blocked || scanResult.riskScore >= this.policy.blockThreshold) {
      reasons.push(
        `Payload riskScore ${scanResult.riskScore} (${scanResult.severity}) exceeds block threshold ${this.policy.blockThreshold}.`
      );
      for (const f of scanResult.findings) {
        reasons.push(`${f.ruleId}: ${f.name} (${f.severity})`);
      }
      return {
        decision: "BLOCK",
        reasons,
        scanResult,
        killSwitchActive,
        projectKey: normalizedProject,
        actionName: normalizedAction,
        actor,
        evaluatedAt: new Date().toISOString()
      };
    }

    if (
      this.policy.highRiskActions.includes(normalizedAction) ||
      scanResult.riskScore >= this.policy.approvalThreshold
    ) {
      if (this.policy.highRiskActions.includes(normalizedAction)) {
        reasons.push(`Action '${normalizedAction}' requires human-in-the-loop approval.`);
      }
      if (scanResult.riskScore >= this.policy.approvalThreshold) {
        reasons.push(
          `Payload riskScore ${scanResult.riskScore} meets or exceeds approval threshold ${this.policy.approvalThreshold}.`
        );
      }
      return {
        decision: "REQUIRE_APPROVAL",
        reasons,
        scanResult,
        killSwitchActive,
        projectKey: normalizedProject,
        actionName: normalizedAction,
        actor,
        evaluatedAt: new Date().toISOString()
      };
    }

    const hasRedactions = scanResult.findings.some((f) => f.redacted);
    if (hasRedactions && this.policy.redactOnAllow) {
      reasons.push("Sensitive PII/credentials were automatically redacted before execution.");
      return {
        decision: "REDACT_AND_ALLOW",
        reasons,
        scanResult,
        killSwitchActive,
        projectKey: normalizedProject,
        actionName: normalizedAction,
        actor,
        evaluatedAt: new Date().toISOString()
      };
    }

    reasons.push("Action and payload passed all ForgeGuard security checks.");
    return {
      decision: "ALLOW",
      reasons,
      scanResult,
      killSwitchActive,
      projectKey: normalizedProject,
      actionName: normalizedAction,
      actor,
      evaluatedAt: new Date().toISOString()
    };
  }

  setKillSwitch(enabled, scope = "GLOBAL", reason = "") {
    this.policy.killSwitch = {
      enabled: Boolean(enabled),
      scope: String(scope || "GLOBAL").trim().toUpperCase(),
      reason: String(reason || "").trim(),
      updatedAt: new Date().toISOString()
    };
    return { ...this.policy.killSwitch };
  }

  updatePolicy(patch = {}) {
    if (typeof patch.blockThreshold === "number") {
      this.policy.blockThreshold = Math.max(1, Math.min(100, patch.blockThreshold));
    }
    if (typeof patch.approvalThreshold === "number") {
      this.policy.approvalThreshold = Math.max(1, Math.min(100, patch.approvalThreshold));
    }
    if (typeof patch.redactOnAllow === "boolean") {
      this.policy.redactOnAllow = patch.redactOnAllow;
    }
    if (Array.isArray(patch.highRiskActions)) {
      this.policy.highRiskActions = [...patch.highRiskActions];
    }
    if (Array.isArray(patch.blockedActions)) {
      this.policy.blockedActions = [...patch.blockedActions];
    }
    if (Array.isArray(patch.readOnlyActions)) {
      this.policy.readOnlyActions = [...patch.readOnlyActions];
    }
    return this.getState();
  }

  getState() {
    return {
      ...this.policy,
      readOnlyActions: [...this.policy.readOnlyActions],
      highRiskActions: [...this.policy.highRiskActions],
      blockedActions: [...this.policy.blockedActions],
      killSwitch: { ...this.policy.killSwitch }
    };
  }
}
