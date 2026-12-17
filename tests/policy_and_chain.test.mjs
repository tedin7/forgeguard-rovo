import test from "node:test";
import assert from "node:assert/strict";
import { appendAuditEntry, canonicalJson, GENESIS_HASH, verifyAuditChain } from "../src/engine/chain.mjs";
import { scanText } from "../src/engine/rules.mjs";

const input = {
  issueKey: "SEC-101",
  summary: "Credential exposure",
  occurredAt: "2026-12-17T10:00:00.000Z",
  ...scanText("password: super-secret-value"),
};

test("hash links are deterministic and anchored to the genesis hash", () => {
  const first = appendAuditEntry([], input);
  const second = appendAuditEntry([first], { ...input, issueKey: "SEC-102" });
  assert.equal(first.previousHash, GENESIS_HASH);
  assert.equal(second.previousHash, first.hash);
  assert.deepEqual(appendAuditEntry([], input), first);
  assert.deepEqual(verifyAuditChain([first, second]), {
    verified: true,
    entryCount: 2,
    chainHeadHash: second.hash,
    errors: [],
  });
});

test("tampering with a violation or hash link fails verification", () => {
  const first = appendAuditEntry([], input);
  const tampered = { ...first, policyDecision: "ALLOW" };
  const result = verifyAuditChain([tampered]);
  assert.equal(result.verified, false);
  assert.match(result.errors.join(" "), /hash mismatch/);
});

test("canonical JSON sorts object keys recursively", () => {
  assert.equal(canonicalJson({ z: 1, a: { d: 2, b: 1 } }), '{"a":{"b":1,"d":2},"z":1}');
});
