export class LicenseRequiredError extends Error {
  constructor() {
    super("An active ForgeGuard license is required for premium compliance features");
    this.name = "LicenseRequiredError";
    this.code = "LICENSE_REQUIRED";
  }
}

export function evaluateLicense(context = {}, env = {}) {
  const environment = String(env.FORGE_ENVIRONMENT || context.environment || "production").toLowerCase();
  if (context?.license?.active === true) {
    return { allowed: true, reason: "ACTIVE_LICENSE", environment };
  }
  const bypassEnvironment = environment === "development" || environment === "staging";
  if (bypassEnvironment && env.FORGEGUARD_LICENSE_BYPASS === "true") {
    return { allowed: true, reason: "NON_PRODUCTION_BYPASS", environment };
  }
  return { allowed: false, reason: "LICENSE_REQUIRED", environment };
}

export function assertLicensed(context = {}, env = {}) {
  const decision = evaluateLicense(context, env);
  if (!decision.allowed) throw new LicenseRequiredError();
  return decision;
}
