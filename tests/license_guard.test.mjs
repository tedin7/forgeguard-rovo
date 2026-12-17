import test from "node:test";
import assert from "node:assert/strict";
import { assertLicensed, evaluateLicense, LicenseRequiredError } from "../src/engine/license_guard.mjs";

test("unlicensed production tenants are blocked even with a bypass variable", () => {
  for (const context of [{}, { license: { active: false } }]) {
    assert.throws(
      () => assertLicensed(context, { FORGE_ENVIRONMENT: "production", FORGEGUARD_LICENSE_BYPASS: "true" }),
      LicenseRequiredError,
    );
  }
});

test("active licenses allow premium export", () => {
  assert.equal(evaluateLicense({ license: { active: true } }).reason, "ACTIVE_LICENSE");
});

test("only development and staging accept the explicit bypass", () => {
  for (const environment of ["development", "staging"]) {
    assert.deepEqual(
      evaluateLicense({}, { FORGE_ENVIRONMENT: environment, FORGEGUARD_LICENSE_BYPASS: "true" }),
      { allowed: true, reason: "NON_PRODUCTION_BYPASS", environment },
    );
  }
  assert.equal(evaluateLicense({}, { FORGE_ENVIRONMENT: "staging" }).allowed, false);
});
