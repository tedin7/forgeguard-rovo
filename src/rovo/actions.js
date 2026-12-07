import { createForgeGuardRuntime } from "../engine/runtime.js";

/**
 * ForgeGuard Rovo - Rovo Action Handlers & Scheduled Trigger
 */

let sharedRuntime = null;

export function getSharedRuntime() {
  if (!sharedRuntime) {
    sharedRuntime = createForgeGuardRuntime();
  }
  return sharedRuntime;
}

export function setSharedRuntime(runtime) {
  sharedRuntime = runtime;
}

function extractInput(event) {
  if (!event || typeof event !== "object") return {};
  if (event.payload && typeof event.payload === "object" && !Array.isArray(event.payload)) {
    return event.payload;
  }
  return event;
}

export async function inspectPayloadAction(event = {}) {
  const input = extractInput(event);
  const runtime = getSharedRuntime();
  const result = runtime.inspectPayload({
    payload: input.payload ?? input.textPayload ?? "",
    issueKey: input.issueKey || null,
    projectKey: input.projectKey || null,
    source: input.source || "rovo-inspect-payload"
  });
  return {
    ok: true,
    action: "inspect-payload",
    ...result
  };
}

export async function checkActionPolicyAction(event = {}) {
  const input = extractInput(event);
  const runtime = getSharedRuntime();
  const result = runtime.evaluateAndLog({
    projectKey: input.projectKey || "GLOBAL",
    actionName: input.actionName || input.proposedAction || "unknown",
    payload: input.payload ?? "",
    actor: input.actor || "rovo-agent",
    issueKey: input.issueKey || null
  });
  return {
    ok: true,
    action: "check-action-policy",
    decision: result.decision,
    reasons: result.reasons,
    killSwitchActive: result.killSwitchActive,
    riskScore: result.scanResult.riskScore,
    severity: result.scanResult.severity,
    redactedText: result.scanResult.redactedText,
    findings: result.scanResult.findings,
    auditEntry: result.auditEntry
  };
}

export async function verifyAuditChainAction() {
  const runtime = getSharedRuntime();
  const verification = runtime.verifyChain();
  return {
    ok: verification.valid,
    action: "verify-audit-chain",
    ...verification
  };
}

export async function toggleKillSwitchAction(event = {}) {
  const input = extractInput(event);
  const runtime = getSharedRuntime();
  const enabled = Boolean(input.enabled);
  const scope = input.scope || "GLOBAL";
  const reason = input.reason || "";
  const actor = input.actor || "rovo-admin";
  const result = runtime.toggleKillSwitch({ enabled, scope, reason, actor });
  return {
    ok: true,
    action: "toggle-kill-switch",
    ...result
  };
}

export async function hourlyChainAuditTrigger() {
  const runtime = getSharedRuntime();
  const verification = runtime.verifyChain();
  const auditEntry = runtime.auditChain.append({
    actor: "forgeguard-scheduler",
    projectKey: "GLOBAL",
    actionName: "hourly_chain_audit",
    decision: verification.valid ? "CHAIN_VERIFIED" : "CHAIN_TAMPER_ALERT",
    riskScore: verification.valid ? 0 : 100,
    severity: verification.valid ? "NONE" : "CRITICAL",
    ruleIds: [],
    summary: verification.valid
      ? `Hourly SHA-256 chain audit passed (${verification.checkedCount} entries verified).`
      : `Hourly SHA-256 chain audit FAILED at index ${verification.brokenAtIndex}: ${verification.error}`
  });

  return {
    ok: verification.valid,
    verification,
    auditEntry
  };
}
