import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { createPreviewServer } from "../demo/local_preview_server.mjs";

async function withServer(run) {
  const server = createPreviewServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    await run(base);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test("preview executes a real scan, verifies the chain, and exports both files", async () => {
  await withServer(async (base) => {
    const initial = await fetch(`${base}/api/state`).then((response) => response.json());
    assert.equal(initial.issues.length, 3);
    assert.equal(initial.chain.verified, true);
    const scan = await fetch(`${base}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ issueKey: "SEC-101" }),
    }).then((response) => response.json());
    assert.equal(scan.policyDecision, "BLOCK");
    assert.ok(scan.violations.some((item) => item.ruleId === "PI001"));
    const exported = await fetch(`${base}/api/export`, { method: "POST" }).then((response) => response.json());
    assert.equal(exported.json.entryCount, 2);
    assert.equal(exported.json.verified, true);
    assert.match(exported.csv, /SEC-101/);
    assert.equal(exported.jsonFile.fileName, "forgeguard-compliance.json");
    assert.equal(exported.csvFile.fileName, "forgeguard-compliance.csv");
  });
});

test("preview HTML is self-contained and exposes the recording controls", async () => {
  await withServer(async (base) => {
    const response = await fetch(base);
    const html = await response.text();
    assert.equal(response.status, 200);
    assert.match(html, /id="scan"/);
    assert.match(html, /id="verify-chain"/);
    assert.match(html, /id="export"/);
    assert.doesNotMatch(html, /https?:\/\/(?!localhost)/);
  });
});
