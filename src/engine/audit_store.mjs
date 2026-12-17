import { appendAuditEntry, verifyAuditChain } from "./chain.mjs";

export const AUDIT_LOG_KEY = "forgeguard:audit:entries:v1";

export async function readAuditLog(storage) {
  const entries = await storage.get(AUDIT_LOG_KEY);
  return Array.isArray(entries) ? entries : [];
}

export async function appendToAuditLog(storage, input) {
  const entries = await readAuditLog(storage);
  const integrity = verifyAuditChain(entries);
  if (!integrity.verified) {
    const error = new Error("Refusing to append to a corrupted audit chain");
    error.code = "AUDIT_CHAIN_CORRUPT";
    throw error;
  }
  const entry = appendAuditEntry(entries, input);
  await storage.set(AUDIT_LOG_KEY, [...entries, entry]);
  return entry;
}
