import { getSharedRuntime } from "../rovo/actions.js";

/**
 * ForgeGuard Rovo - Forge UI Kit 2 Resolver Handlers
 * Uses safe optional dynamic import of @forge/resolver so it loads cleanly
 * both inside Atlassian Forge and in standalone Node.js tests.
 */

export async function getDashboardState({ payload } = {}) {
  const runtime = getSharedRuntime();
  const limit = payload?.limit ?? 50;
  return runtime.getDashboardState(limit);
}

export async function simulateAction({ payload } = {}) {
  const runtime = getSharedRuntime();
  return runtime.evaluateAndLog({
    projectKey: payload?.projectKey || "GLOBAL",
    actionName: payload?.actionName || "update_issue",
    payload: payload?.payload ?? "",
    actor: payload?.actor || "rovo-simulator",
    issueKey: payload?.issueKey || null
  });
}

export async function toggleKillSwitch({ payload } = {}) {
  const runtime = getSharedRuntime();
  return runtime.toggleKillSwitch({
    enabled: Boolean(payload?.enabled),
    scope: payload?.scope || "GLOBAL",
    reason: payload?.reason || "",
    actor: payload?.actor || "jira-admin"
  });
}

export async function updatePolicy({ payload } = {}) {
  const runtime = getSharedRuntime();
  return runtime.updatePolicy(payload?.patch || payload || {}, payload?.actor || "jira-admin");
}

export async function verifyChain() {
  const runtime = getSharedRuntime();
  return runtime.verifyChain();
}

export async function exportComplianceCsv() {
  const runtime = getSharedRuntime();
  return {
    filename: `forgeguard-audit-${new Date().toISOString().slice(0, 10)}.csv`,
    mimeType: "text/csv",
    csv: runtime.exportComplianceCsv()
  };
}

let forgeResolverHandler = null;

async function buildResolverHandler() {
  try {
    const mod = await import("@forge/resolver");
    const Resolver = mod.default || mod.Resolver;
    const resolver = new Resolver();
    resolver.define("getDashboardState", getDashboardState);
    resolver.define("simulateAction", simulateAction);
    resolver.define("toggleKillSwitch", toggleKillSwitch);
    resolver.define("updatePolicy", updatePolicy);
    resolver.define("verifyChain", verifyChain);
    resolver.define("exportComplianceCsv", exportComplianceCsv);
    return resolver.getDefinitions();
  } catch {
    return async function standaloneResolverFallback(req = {}) {
      const fnName = req.call?.functionKey || req.functionKey;
      const map = {
        getDashboardState,
        simulateAction,
        toggleKillSwitch,
        updatePolicy,
        verifyChain,
        exportComplianceCsv
      };
      const fn = map[fnName];
      if (!fn) {
        throw new Error(`Unknown resolver function: ${String(fnName)}`);
      }
      return fn(req);
    };
  }
}

export async function handler(req, context) {
  if (!forgeResolverHandler) {
    forgeResolverHandler = await buildResolverHandler();
  }
  return forgeResolverHandler(req, context);
}
