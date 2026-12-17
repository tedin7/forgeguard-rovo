export async function fetchJiraIssue(requestJira, issueKey) {
  if (!issueKey) throw new TypeError("issueKey is required");
  const response = await requestJira(
    `/rest/api/3/issue/${encodeURIComponent(issueKey)}?fields=summary,description`,
  );
  if (!response.ok) throw new Error(`Jira issue lookup failed with HTTP ${response.status}`);
  return response.json();
}

export async function fetchRecentlyUpdatedIssues(requestJira) {
  const response = await requestJira("/rest/api/3/search/jql", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      jql: "updated >= -1h ORDER BY updated DESC",
      maxResults: 50,
      fields: ["summary", "description"],
    }),
  });
  if (!response.ok) throw new Error(`Scheduled Jira search failed with HTTP ${response.status}`);
  const result = await response.json();
  return result.issues ?? [];
}
