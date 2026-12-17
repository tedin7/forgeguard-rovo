# ForgeGuard Privacy & Security

## Data residency and external egress

ForgeGuard runs on Atlassian Forge Compute with the `nodejs22.x` runtime. Audit entries remain in Forge app storage attached to the customer installation. Jira issue reads use Atlassian's own Jira REST API. The app declares no `remotes`, no `permissions.external`, no external analytics, no external inference endpoint, and no third-party subprocessors. Issue content and audit evidence are not sent to Microfactory Studio or any other external service.

## Minimum scopes

- `storage:app`: stores the append-only audit entries, their SHA-256 links, and policy outcomes in the installing tenant's Forge app storage.
- `read:jira-work`: reads the issue summary and description requested by a user, Rovo action, or hourly scan. It does not grant issue mutation.

The app requests no write, manage, admin, external-fetch, or external-compute scope.

## Deterministic processing and evidence integrity

Sixteen versioned regex rules classify content into `ALLOW`, `REVIEW`, or `BLOCK`. Rule IDs, severity, policy action, and ISO 27001 / SOC 2 / NIS2 mappings are stored with each entry. Every entry hashes its canonical payload and the previous entry hash with SHA-256. Exports include the chain head, entry count, integrity result, UTC export time, and a SHA-256 digest of the canonical bundle. Verification detects modified entries and bundle content; it does not assert legal compliance by itself.

## Retention and deletion

Audit data is retained in Forge app storage until the customer uninstalls the app or Atlassian deletes the installation's app data under the applicable Forge data lifecycle. ForgeGuard adds no external backup and therefore has no external retention copy. Customers should export evidence before uninstalling if their own retention policy requires it.

## Licensing and support

Premium compliance export operations (`exportComplianceBundle` and Rovo `export-compliance-bundle`) fail closed unless `context.license.active` is true. An explicit bypass is limited to development and staging and cannot activate in production.

- **Support:** https://microfactorystudio.uk/support (`support@microfactorymail.uk`)
- **Privacy Policy:** https://microfactorystudio.uk/privacy
- **Terms of Service:** https://microfactorystudio.uk/terms
- **Response targets:** first response within two business days; resolution target for security defects within five business days after reproduction.

## Marketplace trust posture

ForgeGuard is designed for the Runs on Atlassian badge. Final badge eligibility remains subject to Atlassian's Marketplace review and the app's continued zero-egress manifest.
