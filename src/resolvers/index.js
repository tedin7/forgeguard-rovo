import ForgeResolver from "@forge/resolver";
import api, { storage } from "@forge/api";
import { scanText } from "../engine/rules.mjs";
import { fetchJiraIssue, fetchRecentlyUpdatedIssues } from "../engine/jira_client.mjs";
import { issueText, scanIssuesAndAppend } from "../engine/trigger_engine.mjs";
import { verifyAuditChain } from "../engine/chain.mjs";
import { createComplianceBundle } from "../engine/exporter.mjs";
import { assertLicensed, evaluateLicense } from "../engine/license_guard.mjs";
import { appendToAuditLog, readAuditLog } from "../engine/audit_store.mjs";

const resolver = new ForgeResolver();

async function scanAndStore({ issueKey, summary, description }) {
  if (!issueKey) throw new TypeError("issueKey is required");
  const result = scanText(`${summary ?? ""}\n${description ?? ""}`);
  const entry = await appendToAuditLog(storage, {
    issueKey,
    summary: String(summary ?? ""),
    occurredAt: new Date().toISOString(),
    ...result,
  });
  return { ...result, entry, chain: verifyAuditChain(await readAuditLog(storage)) };
}

resolver.define("scanIssue", async ({ payload }) => scanAndStore(payload));

resolver.define("getAuditState", async ({ context }) => {
  const entries = await readAuditLog(storage);
  return {
    entries,
    chain: verifyAuditChain(entries),
    license: evaluateLicense(context, process.env),
  };
});

resolver.define("verifyAuditChain", async () => {
  const entries = await readAuditLog(storage);
  return verifyAuditChain(entries);
});

resolver.define("exportComplianceBundle", async ({ context }) => {
  assertLicensed(context, process.env);
  const entries = await readAuditLog(storage);
  const bundle = createComplianceBundle(entries, { exportedAt: new Date().toISOString() });
  return {
    csv: { fileName: "forgeguard-compliance.csv", mediaType: "text/csv", content: bundle.csv },
    json: {
      fileName: "forgeguard-compliance.json",
      mediaType: "application/json",
      content: `${JSON.stringify(bundle.json, null, 2)}\n`,
    },
    verified: bundle.json.verified,
    entryCount: bundle.json.entryCount,
    chainHeadHash: bundle.json.chainHeadHash,
  };
});

export const handler = resolver.getDefinitions();

export async function runScanIssue({ payload }) {
  const issueKey = payload?.issueKey;
  if (!issueKey) throw new TypeError("issueKey is required");
  const issue = await fetchJiraIssue(api.asApp().requestJira, issueKey);
  return scanAndStore({
    issueKey,
    summary: issue.fields?.summary,
    description: issueText(issue),
  });
}

export async function runExportComplianceBundle({ context }) {
  assertLicensed(context, process.env);
  const entries = await readAuditLog(storage);
  const bundle = createComplianceBundle(entries, { exportedAt: new Date().toISOString() });
  return bundle.json;
}

export async function runScheduledScan() {
  const issues = await fetchRecentlyUpdatedIssues(api.asApp().requestJira);
  const entries = await scanIssuesAndAppend(storage, issues, new Date().toISOString());
  return { scanned: entries.length, entries };
}
