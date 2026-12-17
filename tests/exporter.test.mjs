import test from "node:test";
import assert from "node:assert/strict";
import { appendAuditEntry } from "../src/engine/chain.mjs";
import { createComplianceBundle, verifyComplianceBundle } from "../src/engine/exporter.mjs";
import { scanText } from "../src/engine/rules.mjs";

function fixture() {
  const first = appendAuditEntry([], {
    issueKey: "SEC-101",
    summary: "Comma, quote \" and newline\nremain in one CSV row",
    occurredAt: "2026-12-17T10:00:00.000Z",
    ...scanText("password: super-secret-value"),
  });
  const second = appendAuditEntry([first], {
    issueKey: "SEC-102",
    summary: "Public storage",
    occurredAt: "2026-12-17T10:01:00.000Z",
    ...scanText("The S3 bucket is public"),
  });
  return [first, second];
}

test("CSV and signed JSON preserve every entry and verifiable hash", () => {
  const entries = fixture();
  const output = createComplianceBundle(entries, { exportedAt: "2026-12-17T11:00:00.000Z" });
  assert.equal(output.json.entryCount, 2);
  assert.equal(output.json.verified, true);
  assert.equal(output.json.violationsByStandard.ISO27001.length, 2);
  assert.equal(output.csv.trimEnd().split("\r\n").length, entries.length + 1);
  for (const entry of entries) assert.ok(output.csv.includes(entry.hash));
  assert.deepEqual(verifyComplianceBundle(output.json).verified, true);
  assert.deepEqual(
    createComplianceBundle(entries, { exportedAt: "2026-12-17T11:00:00.000Z" }),
    output,
  );
});

test("bundle tampering and invalid chains fail closed", () => {
  const output = createComplianceBundle(fixture(), { exportedAt: "2026-12-17T11:00:00.000Z" });
  const tampered = structuredClone(output.json);
  tampered.entries[0].summary = "Rewritten history";
  const verification = verifyComplianceBundle(tampered);
  assert.equal(verification.verified, false);
  assert.match(verification.errors.join(" "), /signature mismatch/);
});

test("export requires an explicit UTC timestamp", () => {
  assert.throws(() => createComplianceBundle([], { exportedAt: "2026-12-17" }), /UTC ISO/);
});
