import { appendToAuditLog } from "./audit_store.mjs";
import { scanText } from "./rules.mjs";

export function issueText(issue) {
  return [issue?.fields?.summary, issue?.fields?.description]
    .map((value) => typeof value === "string" ? value : JSON.stringify(value ?? ""))
    .join("\n");
}

export async function scanIssuesAndAppend(storage, issues, occurredAt) {
  const entries = [];
  for (const issue of issues) {
    const result = scanText(issueText(issue));
    entries.push(await appendToAuditLog(storage, {
      issueKey: issue.key,
      summary: issue.fields?.summary,
      occurredAt,
      ...result,
    }));
  }
  return entries;
}
