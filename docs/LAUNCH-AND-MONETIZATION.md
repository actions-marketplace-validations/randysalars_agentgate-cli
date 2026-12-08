# AgentGate Launch and Monetization Playbook

This document defines the open-core distribution funnel, commercial tiers, launch copy drafts, Application Launch Standard status, and rollback procedure for `agentgate-cli` v0.2.3 and companion `agentgate-relay`.

## 1. Open-Core Distribution Funnel

AgentGate acquires users through zero-friction developer tools that require no account, telemetry, or data upload:

1. **Zero-Upload Web Workbench (`web/`)**
   - Deployed as static assets via Cloudflare Workers (`wrangler.jsonc` and `.github/workflows/deploy-worker.yml`).
   - Enforces `Content-Security-Policy: connect-src 'none'` in `web/_headers` so browser network requests are blocked by policy.
   - Provides four interactive tabs: Config & MCP Auditor, Command Firewall Simulator, Swarm Budget & Policy Generator, and MCP Lockfile & Rug-Pull Diff.
   - Converts organic search and social traffic into local CLI and CI adoption.

2. **Zero-Dependency CLI (`agentgate-cli` via npm and GitHub)**
   - Runs on Node.js `>=20` with zero runtime dependencies.
   - Solves local Claude Code `PreToolUse` hook gating, static repo auditing, SHA-256 MCP tool lockfiles, HTTP/stdio MCP proxying, hash-chained JSONL audit ledgers, and local CLI human-in-the-loop (HITL) approval queues.

3. **GitHub Marketplace Action (`action.yml`)**
   - Drops into any CI workflow with `uses: randysalars/agentgate-cli@v0.2.3`.
   - Generates SARIF 2.1.0 alerts for GitHub Code Scanning, self-contained HTML audit artifacts, GitHub Step Summary scorecards, and CI lockfile drift verification.
   - Surfaces team-wide governance needs when multiple repositories adopt AgentGate in CI.

## 2. B2B Team and Organization Pricing Model

The MIT open-source core in this repository remains free for individual developers and self-hosted teams. The planned commercial control plane adds hosted team coordination, compliance retention, and identity integration. (Commercial billing and hosted SaaS endpoints are planned extensions and are not shipped in v0.2.0.)

| Tier | Price | Target Buyer | Included Capabilities |
| --- | --- | --- | --- |
| **OSS Core (MIT)** | $0 | Individual engineers and local CI | Offline `audit`, SARIF/HTML/Markdown reports, GitHub Action, stdio/HTTP MCP proxy, SHA-256 lockfiles, local CLI approval queue, hash-chained JSONL ledger. |
| **Team** | $49 / month | Engineering teams running shared MCP servers and coding agents | Slack and Linear HITL approval relay, versioned organization policy bundles, and nightly MCP schema drift monitoring across repositories. |
| **Org** | $199 / month | Security, platform, and regulated B2B teams | Everything in Team plus immutable hosted compliance audit ledger, SSO/RBAC access control, and SIEM export. |

### Upgrade Triggers from OSS to Paid
- Teams outgrow terminal-only `agentgate approvals` polling and need one-click Slack or Linear approvals for destructive tool calls.
- Security leads need central policy distribution and scheduled drift checks instead of copying `agentgate.policy.json` and `agentgate.lock.json` manually across repositories.
- Compliance teams require tamper-evident ledger retention in a central store with SSO/RBAC and SIEM ingestion.

## 3. Ready-to-Edit Launch Copy

### Show HN Draft

> **Title:** Show HN: AgentGate - Zero-dependency AI agent and MCP security firewall, lockfile, and CI action
>
> We built AgentGate (`agentgate-cli`, MIT) to enforce deterministic guardrails on coding agents and MCP servers outside the LLM context window.
>
> What it does today in pure Node.js (`>=20`, zero runtime dependencies):
>
> - **Static Config and Workflow Auditor (`agentgate audit`):** Scans `.mcp.json`, Claude settings, `AGENTS.md`, and `.github/workflows/*.yml` for hardcoded credentials (`AG-CRED-001`), wildcard permission bypasses (`AG-PERM-001`), unpinned `npx`/`uvx` runners (`AG-MCP-001`), plaintext `http://` MCP URLs (`AG-MCP-002`), hidden Unicode bidi/injection payloads (`AG-INJ-001`), and missing governance controls (`AG-GOV-001`). Outputs text, JSON, SARIF 2.1.0, Markdown, and offline HTML.
> - **Destructive Command Firewall (`agentgate check`, `run`, `proxy`):** Blocks `DROP TABLE`, `TRUNCATE`, `terraform destroy`, `wrangler delete`, `volumeDelete`, `rm -rf /`, `curl | sh`, and force pushes to `main`/`master`. Outputs native Claude Code `PreToolUse` hook JSON.
> - **SHA-256 MCP Tool Lockfile (`agentgate lock`, `verify-lock`):** Canonicalizes MCP `tools/list` names, descriptions, and JSON schemas into SHA-256 hashes to catch silent tool additions, removals, schema drift, and description rug-pulls.
> - **Live MCP Proxy with Budget Breaker and HITL Queue (`agentgate proxy`, `approvals`):** Reserves estimated spend and concurrency slots atomically before dispatching upstream calls, halts repeated call loops, and queues `require_approval` calls with cryptographic `(toolName, args)` fingerprint binding.
> - **Zero-Upload Browser Workbench (`web/`):** Runs the auditor, firewall simulator, budget policy generator, and lockfile rug-pull diff 100% locally in your browser with `CSP: connect-src 'none'`.
>
> Repo: https://github.com/randysalars/agentgate-cli
> Feedback welcome on false positives, missing MCP client config paths, and firewall rules.

### GitHub Marketplace Listing Blurb

> **Name:** AgentGate AI & MCP Security Audit
>
> **Short Description:** Audit MCP configs, agent instructions, and workflows for leaked secrets, unsafe permissions, prompt injections, and tool schema drift with zero dependencies.
>
> **Overview:**
> AgentGate scans your repository offline for AI agent and Model Context Protocol (MCP) risks and optionally verifies `tools/list` manifests against a SHA-256 `agentgate.lock.json` lockfile. It exports SARIF 2.1.0 for GitHub Code Scanning, generates self-contained HTML audit reports, posts Markdown scorecards to `GITHUB_STEP_SUMMARY`, and outputs numeric score (`0-100`), letter grade (`A-F`), and finding counts for workflow gates.

## 4. Application Launch Standard Checklist (20 Controls)

Status definitions: `Verified` (tested with evidence in this repo), `Configured` (implemented in code/config, awaiting live deployment or external review), `Not Applicable` (not used by a stateless CLI and static `connect-src 'none'` site), `Pending Deployment` (blocked on external Cloudflare credentials, DNS, or live device checks).

| # | Control | Status | Evidence / Notes |
| --- | --- | --- | --- |
| 1 | Keep secret API credentials server-side and out of frontend assets, Git, logs, and reports | `Verified` | `npm run audit:self` scores `100/100 (Grade A)` with 0 findings; `redactSecrets()` and `ApprovalQueue` redact credentials before output. |
| 2 | Revoke and rotate any credential ever committed | `Not Applicable` | Zero credentials have been committed to this repository (`AG-CRED-001` passes). |
| 3 | Enforce server-side rate limits, token/concurrency caps, and request size limits | `Configured` | Local HTTP proxy enforces 1 MiB body limits and `BudgetGuard` enforces spend/concurrency/call caps; static `web/` serves no AI or paid endpoints. |
| 4 | Give every route an explicit access policy; auth protected routes; validate webhooks | `Verified` | HTTP proxy enforces Bearer token auth via `--auth-token-env`, validates HTTPS webhook URLs, and verifies single-use approval fingerprints (`test/proxy-cli.test.js`, `test/approval.test.js`). |
| 5 | Enforce per-user ownership in databases, files, and caches | `Not Applicable` | Stateless CLI and zero-upload client-side workbench have no database or multi-tenant storage. |
| 6 | Validate and bound every server input (uploads, query params, webhooks) | `Verified` | `parseArgs`, `loadPolicy`, `auditDirectory` (1 MiB / 2000 files, symlink refusal), and HTTP proxy JSON-RPC validator are unit tested. |
| 7 | Verify AI-provider spending enforcement, quotas, and stop switch | `Verified` | `BudgetGuard` atomic reserve-before-act and `tripStopSwitch()` kill switch verified by `npm test`. |
| 8 | Return safe production errors without stack traces, SQL, credentials, or paths | `Verified` | HTTP proxy error handling returns sanitized JSON without stack traces (`test/proxy-cli.test.js`); `web/404.html` renders static error view. |
| 9 | Configure redacted error tracking, release labels, and tested alert delivery | `Pending Deployment` | Webhook alert delivery is unit tested locally; Cloudflare Workers observability requires live deployment with Cloudflare secrets. |
| 10 | Back up data with retention, protected access, and tested restore | `Not Applicable` | No hosted database or persistent server data exists in v0.2.0. |
| 11 | Provide branded 404/500 pages with correct HTTP status codes | `Verified` | Live Worker (`https://agentgate-audit.randy-232.workers.dev`) returns HTTP `200` with strict `CSP: connect-src 'none'` on `/` and HTTP `404` on unknown paths (`web/404.html`). |
| 12 | Test critical journeys on inexpensive Android hardware | `Pending Deployment` | Real Android hardware testing on the live Cloudflare Worker URL has not yet been performed. |
| 13 | Measure mobile performance and budgets (<3s load) | `Pending Deployment` | `web/` uses zero external fonts or scripts; live mobile load latency has not yet been measured on deployed edge. |
| 14 | Supply accurate server-rendered metadata, canonical URLs, and OG images | `Configured` | Title, description, and Open Graph tags are present in `web/index.html`; canonical URL and live OG check await final Worker domain. |
| 15 | Provide privacy/terms matching actual practices and identify legal-review needs | `Configured` | `web/index.html` footer states zero telemetry/uploads matching `CSP: connect-src 'none'`; legal review is required before launching paid Team/Org billing. |
| 16 | Measure meaningful funnel events without sensitive payloads and honor consent | `Not Applicable` | Zero analytics or tracking scripts exist in v0.2.0 (`CSP: connect-src 'none'`). |
| 17 | Test signup, sandbox payments/webhooks, and password reset end to end | `Not Applicable` | No user accounts, passwords, or payment processing exist in v0.2.0 OSS; required before Team/Org launch. |
| 18 | Configure SPF/DKIM/DMARC, bounce handling, and unsubscribe | `Not Applicable` | No outbound email is sent by v0.2.0 OSS; required before Team/Org onboarding. |
| 19 | Provide and test a user contact channel with abuse controls | `Configured` | GitHub Issues and Security Advisories serve OSS users; dedicated support intake with abuse controls is pending commercial launch. |
| 20 | Document and rehearse rollback with triggers, known-good version, and commands | `Configured` | Rollback procedure is documented in Section 5 below; live Cloudflare Worker rollback rehearsal is pending initial deployment. |

## 5. Rollback Procedure

### Triggers
- A regression in CLI auditing, proxy enforcement, or lockfile verification escapes tests on `master`.
- A static asset change in `web/` breaks workbench rendering, CSP headers (`web/_headers`), or 404 handling.
- A broken npm package release or GitHub Action tag causes CI failures for downstream users.

### Known-Good Baseline
- Previous verified baseline commit on `master`: `838612b7629e` (v0.1.0), or the most recent green commit on `master` where `npm run check` passed.

### Commands

1. **Revert Repository and Trigger Redeploy**
   ```bash
   git checkout master
   git pull origin master
   git revert --no-edit <bad-commit-sha>
   npm run check
   git push origin master
   ```
   Pushing a revert touching `web/` or `wrangler.jsonc` automatically triggers `.github/workflows/deploy-worker.yml` when Cloudflare secrets are configured.

2. **Immediate Cloudflare Worker Rollback (No Git Wait)**
   ```bash
   npx wrangler deployments list
   npx wrangler rollback <known-good-version-id>
   ```
   Verify after rollback that HTTP `GET /` returns `200`, `Content-Security-Policy` still contains `connect-src 'none'`, and an unknown route returns `404` using `web/404.html`.

3. **npm / GitHub Action Rollback**
   ```bash
   # Deprecate a faulty npm version if published
   npm deprecate agentgate-cli@<bad-version> "Known issue; use <known-good-version>"
   ```
   Point workflow consumers back to the last known-good Git tag until a patched release passes `npm run check`.

4. **Responsibility**
   - The repository maintainer who authorized the release or deploy executes the revert/rollback and verifies `npm run check` and live headers before re-releasing.
