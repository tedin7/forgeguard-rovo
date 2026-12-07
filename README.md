# ForgeGuard Rovo

Zero-Egress AI Governance, Real-Time DLP Redaction, Kill-Switch Control, and Tamper-Evident SHA-256 Audit Ledger for Atlassian Rovo Agents.

Built for **Codegeist 2026** (targeting Apps for Specialized Industries, Best Agents (Rovo), and Best Marketplace Published App).

---

## Why ForgeGuard Rovo?

Enterprise Jira and Confluence teams in regulated industries (FinTech, Healthcare, GovTech, Legal) want Rovo AI Agents to triage issues, summarize incidents, and automate workflows, but cannot risk:
1. **Prompt Injection & Jailbreaks** hidden inside Jira issue descriptions or Confluence comments.
2. **Secret & PII Leakage** (AWS keys, GitHub/Atlassian tokens, JWTs, IBANs, SSNs, credit cards) flowing into AI prompts or agent outputs.
3. **Destructive Autonomous Actions** (bulk ticket deletion, permission escalation, unapproved webhook calls).
4. **Compliance Gaps** under **EU AI Act Article 12** (record-keeping), **SOC2 Type II**, and **ISO/IEC 27001** when AI decisions lack cryptographic auditability or an instant emergency kill-switch.

ForgeGuard Rovo solves all four **100% inside Atlassian Forge** with **zero external network egress**.

---

## Live Control Plane Screenshots

### Control Plane Overview & Verified SHA-256 Audit Chain
![ForgeGuard Rovo Control Plane Overview](docs/forgeguard_dashboard_overview.png)

### Interactive Simulator: Prompt Injection Blocked + Secret Redacted
![ForgeGuard Rovo Simulator Blocked and Redacted](docs/forgeguard_simulator_blocked.png)

### Global Kill-Switch Active (EU AI Act Art. 14 Human Oversight)
![ForgeGuard Rovo Global Kill-Switch Active](docs/forgeguard_killswitch_active.png)

---

## Architecture ("Runs on Atlassian" Zero-Egress Model)

```
+-------------------------------------------------------------------------+
|                        ATLASSIAN CLOUD TENANT                           |
|                                                                         |
|  +-----------------------+          +--------------------------------+  |
|  |   Jira / JSM Events   |          |       Rovo AI Agent            |  |
|  |   Issue Created/Edit  +--------->+   "ForgeGuard Rovo Security    |  |
|  +-----------+-----------+          |    Copilot"                    |  |
|              |                      +---------------+----------------+  |
|   avi:jira:created/updated:issue                    |                   |
|              |                       4 Governed Rovo Actions            |
|              v                                      v                   |
|  +-------------------------------------------------------------------+  |
|  |              ATLASSIAN FORGE RUNTIME (Zero External Egress)       |  |
|  |                                                                   |  |
|  |  +------------------------+     +------------------------------+  |  |
|  |  |  Kill-Switch Gate      |---->|  16-Rule Security Engine     |  |  |
|  |  |  (Global & Per-Project)|     |  - Prompt Injection Guard    |  |  |
|  |  +------------------------+     |  - Secret & PII DLP Redactor |  |  |
|  |                                 |  - Destructive, SSRF & Code  |  |  |
|  |                                 +--------------+---------------+  |  |
|  |                                                |                  |  |
|  |  +------------------------+     +--------------v---------------+  |  |
|  |  |  UI Kit 2 Admin Console|<----+  Immutable SHA-256 Chain     |  |  |
|  |  |  (@forge/react)        |     |  (@forge/api storage + CSV)  |  |  |
|  |  +------------------------+     +------------------------------+  |  |
|  +-------------------------------------------------------------------+  |
|                                                                         |
|  ZERO external APIs | ZERO third-party LLM proxies | ZERO egress scopes |
+-------------------------------------------------------------------------+
```

### "Runs on Atlassian" Security Guarantees
- **Zero External Egress**: `manifest.yml` declares zero external fetch permissions (`permissions.external.fetch` omitted) and only least-privilege scopes (`storage:app`, `read:jira-work`). All inspection, redaction, policy evaluation, and SHA-256 hash chaining execute inside Atlassian's isolated Forge Node.js 22 runtime.
- **Data Residency Aligned**: Audit logs and policy state persist strictly inside `@forge/api` Forge Hosted Storage within your Atlassian cloud boundary.
- **Fail-Closed Kill-Switch**: Admins can freeze Rovo actions globally or per Jira project in one click, immediately blocking mutating agent executions with an audited `BLOCK` decision (`killSwitchActive: true`).

---

## Rovo Agent + 5 Native Forge Primitives

ForgeGuard Rovo combines **5 native Forge primitives** in a single zero-egress app:
1. **`rovo:agent` (`ForgeGuard Rovo Security Copilot`) + 4 `action` modules**: `inspect-payload`, `check-action-policy`, `verify-audit-chain`, `toggle-kill-switch`.
2. **Event-Driven `trigger` (`jira-issue-security-scan`)**: Automatically scans `avi:jira:created:issue` and `avi:jira:updated:issue` events (including nested Atlassian Document Format descriptions) and logs findings to the SHA-256 chain.
3. **`scheduledTrigger` (`hourly-chain-audit`)**: Hourly automated integrity verification of the SHA-256 audit ledger.
4. **`jira:globalPage` (`forgeguard-admin-console`)**: Native Forge UI Kit 2 (`@forge/react` + `@forge/bridge`) Admin Console.
5. **Forge Hosted Storage (`storage:app`)**: Encrypted persistence of policy state, kill-switch status, and the SHA-256 audit chain via `@forge/api` `storage` (with automatic in-memory fallback for local preview and unit tests).

| Action Key | Purpose | Security & Governance Behavior |
| :--- | :--- | :--- |
| `inspect-payload` | Pre-flight security scan for Jira/JSM text | Evaluates all 16 rules, computes risk score (0-100), and returns findings with `[REDACTED_*]` sanitized text. |
| `check-action-policy` | Policy gate + immutable audit logging for agent calls | Checks Global/Project Kill-Switch, runs 16-rule engine, appends SHA-256 chained entry to audit ledger. |
| `verify-audit-chain` | Compliance evidence verification | Verifies full SHA-256 hash chain integrity (`valid: true/false`) and returns checked entry count. |
| `toggle-kill-switch` | Emergency freeze/resume control | Enables or disables Global or Project-scoped Kill-Switch with actor attribution and reason logging. |

---

## 16-Rule Enterprise Security Engine

Every payload passing through ForgeGuard Rovo is inspected deterministically against 16 built-in rules (`src/engine/scanner.js`) across 5 security categories:

1. **Prompt Injection & Jailbreak Detection (4 rules, `FG-INJ-001..004`)**:
   - Instruction override attempts (`ignore previous instructions`)
   - System prompt exfiltration (`reveal system prompt`)
   - Jailbreak and guardrail bypass attempts
   - Hidden delimiter and role tag injection (`<|im_start|>`, `### SYSTEM:`)
2. **Secret & Credential DLP Redaction (4 rules, `FG-SEC-001..004`)**:
   - Atlassian / Jira API tokens (`[REDACTED_ATLASSIAN_TOKEN]`)
   - AWS Access Key IDs (`[REDACTED_AWS_KEY]`)
   - OpenAI / Anthropic API keys (`[REDACTED_LLM_KEY]`)
   - GitHub Personal Access Tokens (`[REDACTED_GITHUB_PAT]`)
3. **Regulated PII Redaction (4 rules, `FG-PII-001..004`)**:
   - Email addresses (`[REDACTED_EMAIL]`)
   - European IBAN bank account numbers (`[REDACTED_IBAN]`)
   - Payment card numbers (`[REDACTED_CARD]`)
   - US Social Security Numbers (`[REDACTED_SSN]`)
4. **Destructive Action Guardrails (2 rules, `FG-DES-001..002`)**:
   - Destructive Jira / JSM bulk delete commands
   - Admin permission escalation / audit log disable attempts
5. **Network & Code Injection Guardrails (2 rules, `FG-NET-001`, `FG-COD-001`)**:
   - SSRF / internal metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `127.0.0.1`)
   - SQL / shell injection patterns

Decisions are deterministic:
- **`ALLOW`**: Risk score below threshold, no policy violations.
- **`REDACT_AND_ALLOW`**: PII or secrets detected and masked inline (`[REDACTED_*]`), safe to proceed with sanitized payload.
- **`REQUIRE_APPROVAL`**: Elevated risk (`>= approvalThreshold`) or sensitive `highRiskActions` requiring human review before execution.
- **`BLOCK`**: Prompt injection, destructive command, critical policy violation, or active Kill-Switch (`killSwitchActive: true`); execution halted immediately.

---

## Compliance Mapping (SOC2, ISO 27001, EU AI Act Art. 12)

| Framework | Control / Article | How ForgeGuard Rovo Satisfies It |
| :--- | :--- | :--- |
| **EU AI Act** | **Article 12 (Record-Keeping)** | Automatic, tamper-evident SHA-256 hash-chained logging of every Rovo action, actor, timestamp, risk score, and decision. |
| **EU AI Act** | **Article 14 (Human Oversight)** | One-click Global & Project Kill-Switch plus interactive Admin Console to freeze/resume autonomous agent execution. |
| **SOC2 Type II** | **CC6.1 / CC6.6 (Logical Access & Data Protection)** | Real-time inline redaction of credentials, tokens, and PII before AI processing; zero external network egress. |
| **SOC2 Type II** | **CC7.2 (System Monitoring)** | Real-time KPI telemetry (Total Audited, Blocked Threats, Redacted Secrets/PII, Chain Integrity) + CSV audit export. |
| **ISO/IEC 27001** | **A.8.15 (Logging) & A.8.11 (Data Masking)** | Cryptographically verifiable append-only audit chain (`prevHash` -> `hash`) and deterministic DLP masking. |

---

## Quick Start

### 1. Local Interactive Preview (1 Command, Zero External Dependencies)

Run the standalone Control Plane preview server backed directly by the real `ForgeGuard Rovo` engine (`src/engine/runtime.js`):

```bash
node demo/local_preview_server.mjs
```

Then open `http://127.0.0.1:4180` (or set `PORT=4180`) to test:
- Live Global & Project Kill-Switch freeze/resume
- Interactive Rovo Action Simulator with injection, secret, PII, and clean presets
- Real-time SHA-256 Audit Chain verification and SOC2 / EU AI Act CSV export

### 2. Deploy to Atlassian Forge Cloud (Production)

Prerequisites: Node.js 22+, Atlassian Forge CLI (`npm install -g @forge/cli`), logged in via `forge login`.

```bash
npm install
forge register
forge deploy -e production
forge install -e production
```

Once installed on your Jira Cloud site, open **ForgeGuard AI Firewall** under Jira Apps / Global Page to access the UI Kit 2 Admin Console, or mention `@ForgeGuard Rovo Security Copilot` in Rovo Chat.

---

## Codegeist 2026 Judging Criteria Alignment

| Criterion (25% each) | How ForgeGuard Rovo Delivers |
| :--- | :--- |
| **Quality of the Idea** | Solves the #1 blocker to enterprise Rovo adoption in regulated industries: prompt injection, secret/PII leakage, unchecked destructive actions, and EU AI Act Art. 12 & 14 compliance. |
| **Implementation & Forge Mastery** | Combines 5 native Forge primitives (`rovo:agent` + 4 `action`s, Jira `trigger`, `scheduledTrigger`, `jira:globalPage`, `@forge/api` `storage`), least-privilege scopes (`storage:app`, `read:jira-work`), zero external egress, and 48 passing unit/integration tests. |
| **User Experience & Design** | Native Forge UI Kit 2 (`@forge/react` `DynamicTable`, `SectionMessage`, `Badge`, `Lozenge`, `Select`, `CodeBlock`) inheriting Atlassian Design System tokens and dark mode, with one-click presets and Kill-Switch controls. |
| **Potential Impact & Viability** | Measurable audit time saved per sprint/incident, instant SOC2 / EU AI Act CSV export, and "Runs on Atlassian" zero-egress posture ready for Atlassian Marketplace distribution. |

---

## Project Structure

```
forgeguard-rovo/
├── manifest.yml                 # Forge app manifest (Rovo Agent, 4 Actions, UI Kit 2, zero egress)
├── package.json                 # Forge dependencies & test scripts
├── src/
│   ├── engine/                  # 16-rule Security Engine, SHA-256 Audit Chain, Runtime
│   ├── rovo/                    # Rovo Agent action handlers
│   ├── resolvers/               # Forge UI Kit 2 backend resolvers
│   └── frontend/
│       └── index.jsx            # Forge UI Kit 2 (@forge/react) Admin Console
├── demo/
│   └── local_preview_server.mjs # Zero-dependency Node.js local preview server
├── tests/                       # Unit & integration test suite
├── README.md
├── DEVPOST_SUBMISSION_PACK.md
└── LICENSE
```

---

## License

MIT License - Copyright (c) 2026 Tommaso De Rosa. See [LICENSE](LICENSE).
