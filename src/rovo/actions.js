import { createForgeGuardRuntime } from "../engine/runtime.js";
import { extractAdfText, loadRuntime, saveRuntime } from "../engine/storage.js";

/**
 * ForgeGuard Rovo - Rovo Action Handlers, Jira Event Triggers & Scheduled Audit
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

export async function getPersistentRuntime() {
  if (sharedRuntime) {
    return { runtime: sharedRuntime, persist: async () => false };
  }
  const runtime = await loadRuntime();
  return {
    runtime,
    persist: async () => saveRuntime(runtime)
  };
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
  const { runtime } = await getPersistentRuntime();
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
  const { runtime, persist } = await getPersistentRuntime();
  const result = runtime.evaluateAndLog({
    projectKey: input.projectKey || "GLOBAL",
    actionName: input.actionName || input.proposedAction || "unknown",
    payload: input.payload ?? "",
    actor: input.actor || "rovo-agent",
    issueKey: input.issueKey || null
  });
  await persist();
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
  const { runtime } = await getPersistentRuntime();
  const verification = runtime.verifyChain();
  return {
    ok: verification.valid,
    action: "verify-audit-chain",
    ...verification
  };
}

export async function toggleKillSwitchAction(event = {}) {
  const input = extractInput(event);
  const { runtime, persist } = await getPersistentRuntime();
  const enabled = Boolean(input.enabled);
  const scope = input.scope || "GLOBAL";
  const reason = input.reason || "";
  const actor = input.actor || "rovo-admin";
  const result = runtime.toggleKillSwitch({ enabled, scope, reason, actor });
  await persist();
  return {
    ok: true,
    action: "toggle-kill-switch",
    ...result
  };
}

export async function issueSecurityScanTrigger(event = {}) {
  const issue = event.issue || {};
  const fields = issue.fields || {};
  const issueKey = issue.key || event.issueKey || null;
  const derivedProject = issueKey && issueKey.includes("-") ? issueKey.split("-")[0] : null;
  const projectKey = fields.project?.key || event.projectKey || derivedProject || "GLOBAL";
  const summaryText = typeof fields.summary === "string" ? fields.summary : "";
  const descriptionText = extractAdfText(fields.description);
  const combinedPayload = [summaryText, descriptionText].filter(Boolean).join("\n").trim();
  const actor =
    fields.reporter?.displayName ||
    fields.creator?.displayName ||
    event.atlassianId ||
    "jira-issue-event";

  const { runtime, persist } = await getPersistentRuntime();
  const result = runtime.evaluateAndLog({
    projectKey,
    actionName: "jira_issue_event",
    payload: combinedPayload,
    actor,
    issueKey
  });
  await persist();

  return {
    ok: true,
    action: "jira-issue-security-scan",
    eventType: event.eventType || "avi:jira:created:issue",
    issueKey,
    projectKey: result.projectKey,
    decision: result.decision,
    riskScore: result.scanResult.riskScore,
    severity: result.scanResult.severity,
    redactedText: result.scanResult.redactedText,
    findings: result.scanResult.findings,
    auditEntry: result.auditEntry
  };
}

export async function hourlyChainAuditTrigger() {
  const { runtime, persist } = await getPersistentRuntime();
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
  await persist();

  return {
    ok: verification.valid,
    verification,
    auditEntry
  };
}
