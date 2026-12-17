import test from "node:test";
import assert from "node:assert/strict";
import { fetchJiraIssue, fetchRecentlyUpdatedIssues } from "../src/engine/jira_client.mjs";

test("Rovo issue lookup uses only the Atlassian Jira REST boundary", async () => {
  let requested;
  const issue = await fetchJiraIssue(async (path) => {
    requested = path;
    return { ok: true, status: 200, json: async () => ({ key: "SEC-1", fields: { summary: "Safe" } }) };
  }, "SEC-1");
  assert.equal(issue.key, "SEC-1");
  assert.equal(requested, "/rest/api/3/issue/SEC-1?fields=summary,description");
});

test("scheduled Rovo search uses the bounded Jira JQL endpoint", async () => {
  let options;
  const issues = await fetchRecentlyUpdatedIssues(async (path, init) => {
    assert.equal(path, "/rest/api/3/search/jql");
    options = init;
    return { ok: true, status: 200, json: async () => ({ issues: [{ key: "SEC-2" }] }) };
  });
  assert.equal(issues.length, 1);
  assert.equal(JSON.parse(options.body).maxResults, 50);
  assert.equal(options.method, "POST");
});

test("Atlassian API errors propagate instead of producing a false clean scan", async () => {
  await assert.rejects(
    () => fetchJiraIssue(async () => ({ ok: false, status: 429 }), "SEC-1"),
    /HTTP 429/,
  );
});
