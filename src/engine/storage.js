import { createForgeGuardRuntime } from "./runtime.js";

/**
 * ForgeGuard Rovo - Forge Hosted Storage Adapter & ADF Text Extractor
 * Uses @forge/kvs when running inside Atlassian Forge and falls back
 * gracefully to in-memory execution in local preview and Node.js tests.
 */

export const STORAGE_KEYS = {
  POLICY: "forgeguard:policy:v1",
  AUDIT_CHAIN: "forgeguard:auditChain:v1"
};

let cachedForgeStorage;

/**
 * Recursively extracts plain text from Atlassian Document Format (ADF) nodes
 * or returns string payloads as-is.
 */
export function extractAdfText(node) {
  if (typeof node === "string") return node;
  if (!node || typeof node !== "object") return "";
  if (Array.isArray(node)) {
    return node.map(extractAdfText).filter(Boolean).join(" ");
  }
  const parts = [];
  if (typeof node.text === "string") {
    parts.push(node.text);
  }
  if (Array.isArray(node.content)) {
    for (const child of node.content) {
      const text = extractAdfText(child);
      if (text) parts.push(text);
    }
  }
  return parts.join(" ").replace(/\s+/g, " ").trim();
}

export async function getForgeStorage() {
  if (cachedForgeStorage !== undefined) {
    return cachedForgeStorage;
  }
  try {
    const mod = await import("@forge/kvs");
    cachedForgeStorage = mod?.kvs || mod?.default || null;
  } catch {
    cachedForgeStorage = null;
  }
  return cachedForgeStorage;
}

export async function loadRuntime(storageBackend) {
  const backend = storageBackend !== undefined ? storageBackend : await getForgeStorage();
  if (!backend || typeof backend.get !== "function") {
    return createForgeGuardRuntime();
  }

  const [savedPolicy, savedEntries] = await Promise.all([
    backend.get(STORAGE_KEYS.POLICY),
    backend.get(STORAGE_KEYS.AUDIT_CHAIN)
  ]);

  if (savedPolicy || savedEntries) {
    return createForgeGuardRuntime({
      policy: savedPolicy || {},
      entries: Array.isArray(savedEntries) ? savedEntries : undefined
    });
  }

  const runtime = createForgeGuardRuntime();
  await saveRuntime(runtime, backend);
  return runtime;
}

export async function saveRuntime(runtime, storageBackend) {
  const backend = storageBackend !== undefined ? storageBackend : await getForgeStorage();
  if (!backend || typeof backend.set !== "function" || !runtime) {
    return false;
  }

  await Promise.all([
    backend.set(STORAGE_KEYS.POLICY, runtime.policyEngine.getState()),
    backend.set(STORAGE_KEYS.AUDIT_CHAIN, runtime.auditChain.entries)
  ]);
  return true;
}
