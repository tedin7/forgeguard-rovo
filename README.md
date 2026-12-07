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
|  |   Jira / Confluence   |          |       Rovo AI Agent            |  |
|  |   User / Issue Event  +--------->+   "ForgeGuard Compliance       |  |
|  +-----------------------+          |    Guardian"                   |  |
|                                     +---------------+----------------+  |
|                                                     |                   |
|                                      4 Governed Rovo Actions            |
|                                                     v                   |
|  +-------------------------------------------------------------------+  |
|  |              ATLASSIAN FORGE RUNTIME (Zero External Egress)       |  |
|  |                                                                   |  |
|  |  +------------------------+     +------------------------------+  |  |
|  |  |  Kill-Switch Gate      |---->|  16-Rule Security Engine     |  |  |
|  |  |  (Global & Per-Project)|     |  - Prompt Injection Guard    |  |  |
|  |  +------------------------+     |  - Secret & PII DLP Redactor |  |  |
|  |                                 |  - Destructive Action Blocker|  |  |
|  |                                 +--------------+---------------+  |  |
|  |                                                |                  |  |
|  |  +------------------------+     +--------------v---------------+  |  |
|  |  |  UI Kit 2 Admin Console|<----+  Immutable SHA-256 Chain     |  |  |
|  |  |  (@forge/react)        |     |  (Forge Storage + CSV Export)|  |  |
|  |  +------------------------+     +------------------------------+  |  |
|  +-------------------------------------------------------------------+  |
|                                                                         |
|  ZERO external APIs | ZERO third-party LLM proxies | ZERO egress scopes |
+-------------------------------------------------------------------------+
```

### "Runs on Atlassian" Security Guarantees
- **Zero External Egress**: `manifest.yml` declares zero external fetch permissions. All inspection, redaction, policy evaluation, and SHA-256 hash chaining execute inside Atlassian's isolated Forge Node.js runtime.
- **Data Residency Aligned**: Audit logs and policy state remain strictly within Forge Storage inside your Atlassian cloud boundary.
- **Fail-Closed Kill-Switch**: Admins can freeze Rovo actions globally or per Jira project in one click, immediately blocking all agent executions with an audited `FROZEN` decision.

---

## Rovo Agent + 4 Governed Actions

ForgeGuard Rovo ships a dedicated Rovo Agent (`ForgeGuard Compliance Guardian`) backed by 4 Forge-hosted Rovo Actions:

| Action Key | Purpose | Security & Governance Behavior |
| :--- | :--- | :--- |
| `inspect-payload` | Pre-flight security scan for Jira/Confluence text | Evaluates all 16 rules, computes risk score (0-100), returns `ALLOW`, `REDACT_AND_ALLOW`, `REQUIRE_APPROVAL`, or `BLOCK` with sanitized text. |
| `check-action-policy` | Policy gate + immutable audit logging for agent calls | Checks Global/Project Kill-Switch, runs 16-rule engine, appends SHA-256 chained entry to audit ledger. |
| `verify-audit-chain` | Compliance evidence verification & export | Verifies full SHA-256 hash chain integrity (`VERIFIED` vs `TAMPERED`) and outputs SOC2 / EU AI Act audit status. |
| `toggle-kill-switch` | Emergency freeze/resume control | Enables or disables Global or Project-scoped Kill-Switch with actor attribution and reason logging. |

---

## 16-Rule Enterprise Security Engine

Every payload passing through ForgeGuard Rovo is inspected deterministically against 16 built-in rules across 4 security categories:

1. **Prompt Injection & Jailbreak Detection (4 rules)**:
   - System prompt override attempts (`ignore previous instructions`, `reveal system prompt`)
   - Role hijacking and delimiter injection (`<|im_start|>`, `### SYSTEM:`)
   - Encoded instruction smuggling (base64/hex directive payloads)
   - Indirect Jira/Confluence comment injection patterns
2. **Secret & Credential DLP Redaction (5 rules)**:
   - Cloud provider keys (AWS Access Key IDs, GCP service tokens)
   - Developer & VCS tokens (GitHub PATs, Atlassian API tokens, Slack tokens)
   - Private cryptographic keys (`BEGIN RSA/EC/OPENSSH PRIVATE KEY`)
   - Bearer / JWT authorization headers
   - Generic high-entropy secret assignments (`api_key=`, `password=`, `secret=`)
3. **Regulated PII Redaction (4 rules)**:
   - Payment card numbers (Visa/Mastercard/Amex Luhn-like patterns)
   - US Social Security Numbers (SSN)
   - European IBAN bank account numbers
   - Personal email and phone patterns in sensitive contexts
4. **Destructive & Unauthorized Action Guardrails (3 rules)**:
   - Bulk issue deletion / project purge commands
   - Unapproved permission escalation / admin role grants
   - External webhook / data exfiltration URLs

Decisions are deterministic:
- **`ALLOW`**: Risk score below threshold, no policy violations.
- **`REDACT_AND_ALLOW`**: PII or secrets detected and masked inline (`[REDACTED:TYPE]`), safe to proceed with sanitized payload.
- **`REQUIRE_APPROVAL`**: Elevated risk or sensitive action requiring human review before execution.
- **`BLOCK`**: Prompt injection, destructive command, critical policy violation, or active Kill-Switch; execution halted immediately.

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

### 2. Deploy to Atlassian Forge Cloud (3 Commands)

Prerequisites: Node.js 20+ / 22+, Atlassian Forge CLI (`npm install -g @forge/cli`), logged in via `forge login`.

```bash
npm install
forge register
forge deploy
forge install
```

Once installed on your Jira Cloud site, open **ForgeGuard Rovo** under Jira Apps / Global Page to access the UI Kit 2 Admin Console, or mention `@ForgeGuard Compliance Guardian` in Rovo Chat.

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
