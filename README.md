# agentgate-cli

Zero-dependency AI agent and MCP security firewall, reserve-before-act budget circuit breaker, schema lockfile guard, and zero-upload browser auditor.

- **Live Zero-Upload Browser Workbench:** https://agentgate-audit.randy-232.workers.dev (`CSP: connect-src 'none'`, zero uploads)
- **Companion Agent-Ops Suite:** [AgentOps Kit Hub](https://agentops-kit.randy-232.workers.dev), [agentgate-relay](https://github.com/randysalars/agentgate-relay) ([Live Simulator](https://agentgate-relay.randy-232.workers.dev)), [mcpcheck-cli](https://github.com/randysalars/mcpcheck-cli) ([Live](https://mcpcheck-audit.randy-232.workers.dev)), and [swarmtrace-cli](https://github.com/randysalars/swarmtrace-cli) ([Live](https://swarmtrace-audit.randy-232.workers.dev))
- **Run Immediately via GitHub:** `npx git+https://github.com/randysalars/agentgate-cli.git audit .`
- **Package Name Notice:** Do not run `npx agentgate-cli` from npmjs.org — the unscoped `agentgate-cli` package name on npm belongs to an unrelated third party. Always install from this GitHub repository URL.
- **Firewall Hardening & B2B Sprint Guide:** [docs/firewall-hardening-and-sprint-guide.md](docs/firewall-hardening-and-sprint-guide.md)

## Why AgentGate Exists

Production autonomous coding agents and multi-agent swarms fail in predictable ways:
- Over-scoped credentials and missing command firewalls allow destructive mutations such as `DROP TABLE`, `TRUNCATE`, or cloud volume wipes.
- Unpinned MCP servers (`npx -y`) and poisoned tool descriptions introduce silent supply-chain and prompt-injection risks.
- Parallel swarm bursts and step-repetition loops overrun token budgets before alerting catches up.

AgentGate enforces deterministic guardrails outside the LLM context window with zero runtime dependencies.

## Security and Privacy Guarantees

- **100% Offline Static Audits:** `agentgate audit` makes zero network calls. Configs, schemas, and secrets never leave your machine.
- **Automatic Secret Redaction:** Audit snippets, approval tickets, and hash-chained JSONL ledgers redact recognized keys and credentialed URIs before printing or writing.
- **Zero-Upload Browser Workbench:** `web/` ships with strict Cloudflare Workers static headers (`Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'none'`), zero external CDN scripts, and zero server uploads.
- **Zero Runtime Dependencies:** Pure Node.js ESM (`>=20`) using built-in modules only.

## Quick Start

Run directly with Node `>=20`:

```bash
# Audit MCP configs, agent settings, instruction docs, and workflows
node ./bin/agentgate.js audit . --fail-on high

# Output GitHub Code Scanning SARIF 2.1.0, Markdown scorecard, or offline HTML report
node ./bin/agentgate.js audit . --sarif > agentgate.sarif
node ./bin/agentgate.js audit . --markdown > agentgate-report.md
node ./bin/agentgate.js audit . --html > agentgate-report.html
node ./bin/agentgate.js audit . --github-summary

# Check a shell command against the destructive command firewall
node ./bin/agentgate.js check --command "DROP TABLE users;" --json

# Run as a Claude Code PreToolUse hook
node ./bin/agentgate.js check --command "npm test" --hook claude

# Generate a starter policy or Claude hook snippet
node ./bin/agentgate.js init-policy --out agentgate.policy.json
node ./bin/agentgate.js init-hook --target claude
```

## GitHub Action Usage

Use the composite action (`action.yml`) in `.github/workflows/` to audit repositories, upload SARIF to GitHub Code Scanning, archive HTML reports, post a Markdown scorecard to `GITHUB_STEP_SUMMARY`, and optionally verify `agentgate.lock.json`:

```yaml
name: AgentGate Security Audit
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  agentgate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run AgentGate audit
        id: agentgate
        uses: randysalars/agentgate-cli@v0.2.3
        with:
          target-dir: .
          fail-on: high
          sarif-file: agentgate.sarif
          html-file: agentgate-report.html
          github-summary: 'true'
          # Optional MCP tool lockfile check:
          # lockfile: agentgate.lock.json
          # tools-file: tools.json
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: agentgate.sarif
```

Outputs exposed by the action: `score` (`0-100`), `grade` (`A-F`), and `findings-total` (integer count).

## Human-in-the-Loop (HITL) Approval Queue Quickstart

When running the HTTP MCP proxy with `--enable-approvals` (local queue) or `--approval-relay <url>` (synchronized Slack HITL relay), tool calls matching `require_approval` return a redacted approval ticket ID (`JSON-RPC` error `-32005`) with a cryptographic SHA-256 `(toolName, args)` fingerprint.

### Managed Hosted Relay Plans (Zero Cloudflare Maintenance)
- **Hosted Team Relay ($49/mo — 10,000 tickets/mo, 30-day ledger):** [Subscribe via Stripe](https://buy.stripe.com/14AeVe92kf4Nehmcm72Fa0f)
- **Hosted Org Relay ($199/mo — 100,000 tickets/mo, 90-day ledger):** [Subscribe via Stripe](https://buy.stripe.com/8x28wQ6Uc09Tehm1Ht2Fa0g)
- **Hosted Enterprise Relay ($999/mo — 1,000,000 tickets/mo, SOC2/ISO compliance report):** [Subscribe via Stripe](https://buy.stripe.com/8x23cw7Yg5ud4GM2Lx2Fa0k)
- **Post-Checkout Token Claim:** Redeem your single-use `RELAY_API_TOKEN` at https://agentgate-relay.randy-232.workers.dev/v1/claim, or deploy self-hosted (MIT) from [agentgate-relay](https://github.com/randysalars/agentgate-relay).

For Slack-based operator reviews, pair the proxy with the companion Cloudflare Workers Slack approval relay ([agentgate-relay](https://github.com/randysalars/agentgate-relay), live simulator at https://agentgate-relay.randy-232.workers.dev) using `--approval-relay <your-worker-url>` and `--approval-relay-token-env RELAY_API_TOKEN`. Operators inspect and resolve pending tickets from the CLI:

```bash
# 1. Start the HTTP MCP proxy with synchronized HITL relay approvals
export AGENTGATE_PROXY_TOKEN="replace-with-runtime-token"
export RELAY_API_TOKEN="replace-with-relay-bearer-secret"
node ./bin/agentgate.js proxy --mode http --host 127.0.0.1 --port 8787 \
  --upstream-url https://mcp.example.internal/rpc \
  --auth-token-env AGENTGATE_PROXY_TOKEN \
  --approval-relay https://your-agentgate-relay.workers.dev \
  --approval-relay-token-env RELAY_API_TOKEN

# 2. List pending approval tickets
node ./bin/agentgate.js approvals list --url http://127.0.0.1:8787 \
  --auth-token-env AGENTGATE_PROXY_TOKEN

# 3. Approve or deny a specific ticket ID (single-use anti-replay consumption)
node ./bin/agentgate.js approvals approve <ticket-id> --url http://127.0.0.1:8787 \
  --auth-token-env AGENTGATE_PROXY_TOKEN --note "Verified target environment"
node ./bin/agentgate.js approvals deny <ticket-id> --url http://127.0.0.1:8787 \
  --auth-token-env AGENTGATE_PROXY_TOKEN --note "Rejected unsafe mutation"
```

## Full CLI Reference

```text
agentgate audit [dir] [--json] [--sarif] [--markdown] [--html] [--github-summary] [--fail-on critical|high|medium|low|none] [--include-fixtures]
agentgate check --command "<cmd>" [--policy <file>] [--hook claude] [--json]
agentgate check --tool <name> [--args '<json>'] [--policy <file>] [--hook claude] [--json]
agentgate init-policy [--out agentgate.policy.json] [--force]
agentgate init-hook [--target claude]
agentgate lock <tools.json> [--out agentgate.lock.json] [--server <name>]
agentgate verify-lock <lockfile> <tools.json> [--json]
agentgate ledger verify <ledger.jsonl> [--json]
agentgate proxy --mode stdio --upstream-cmd <cmd> [--upstream-arg <arg>...] [--policy <file>] [--lock <file>] [--max-usd <n>] [--max-calls <n>] [--ledger <file>]
agentgate proxy --mode http [--host 127.0.0.1] [--port 8787] --upstream-url <url> [--auth-token-env <VAR>] [--policy <file>] [--lock <file>] [--max-usd <n>] [--max-calls <n>] [--ledger <file>] [--enable-approvals] [--approval-webhook <url>] [--approval-webhook-token-env <VAR>] [--approval-relay <url>] [--approval-relay-token-env <VAR>]
agentgate approvals <list|approve|deny> [id] --url <http://127.0.0.1:8787> [--auth-token-env <VAR>] [--note "<text>"] [--json]
agentgate run [--policy <file>] [--ledger <file>] -- <cmd...>
agentgate --help | --version
```

## Core Capabilities

### 1. Static Agent and MCP Security Auditor (`audit`)
Scans `.mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, `.claude/settings*.json`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `action.yml`, and `.github/workflows/*.yml`:
- `AG-CRED-001`: Hardcoded API keys, cloud tokens, private keys, or password-bearing DB URIs.
- `AG-PERM-001`: Dangerous permission bypass flags (`--dangerously-skip-permissions`, `Bash(*)`, `autoApprove: ["*"]`).
- `AG-MCP-001`: Unpinned `npx -y` or `uvx` MCP runners without pinned versions.
- `AG-MCP-002`: Unencrypted `http://` remote MCP server endpoints.
- `AG-INJ-001`: Hidden Unicode bidirectional/zero-width characters, untrusted workflow input interpolation, and prompt-injection tool poisoning phrases.
- `AG-GOV-001`: Configured MCP/agent environments missing explicit deny or budget controls.

Supports plain/ANSI text, `--json`, `--sarif` (SARIF 2.1.0), `--markdown`, `--html` (self-contained offline dark report), and `--github-summary` (appends Markdown to `$GITHUB_STEP_SUMMARY`).

### 2. Runtime Command and Tool Firewall (`check`, `run`, `proxy`)
- Blocks destructive SQL (`DROP TABLE`, `TRUNCATE`, unbounded `DELETE`), cloud/infra wipes (`volumeDelete`, `terraform destroy`, `wrangler delete`, `kubectl delete ns`, `gh repo delete`, `aws s3 rb --force`), dangerous shell pipes (`curl | sh`), and force git pushes.
- `agentgate run` strips sensitive environment variables (`DATABASE_URL`, `STRIPE_*`, `RAILWAY_*`, `OPENAI_*`, `AWS_*`) before spawning child commands unless allowlisted in policy.
- `agentgate check --hook claude` outputs valid Claude Code `PreToolUse` JSON (`allow`, `deny`, or `ask`).

### 3. Reserve-Before-Act Budget and Loop Circuit Breaker (`proxy`)
- Reserves estimated cost and a concurrency slot synchronously before dispatching upstream MCP calls so concurrent swarm bursts cannot race past `maxUsd` or `maxConcurrent`.
- Trips `LOOP_DETECTED` when an agent repeats identical canonical `tool + arguments` calls past `maxConsecutiveRepeats`.
- Includes an instant stop switch and releases reserved funds if an upstream call fails.

### 4. MCP Tool Schema Lockfile (`lock`, `verify-lock`)
- Computes canonical SHA-256 hashes over each MCP tool's name, description, and JSON `inputSchema`.
- Detects silent tool additions, removals, schema drift, and rug-pull description poisoning in CI or live `tools/list` proxy responses.

### 5. Tamper-Evident Audit Ledger (`ledger verify`)
- Appends redacted JSONL decision logs linked by `prevHash` and SHA-256 `entryHash` starting from `GENESIS`.
- `agentgate ledger verify <file>` detects any modified, inserted, or deleted entry.

### 6. Zero-Upload Browser Workbench (`web/`)
Four client-side tabs running strictly under `CSP: connect-src 'none'`:
1. **Tab 1: Config & MCP Auditor** for `.mcp.json`, Claude settings, and `AGENTS.md`.
2. **Tab 2: Command Firewall Simulator** with live Claude Code `PreToolUse` hook preview.
3. **Tab 3: Swarm Budget & Policy Generator** outputting `agentgate.policy.json` and exact proxy commands.
4. **Tab 4: MCP Lockfile & Rug-Pull Diff** comparing baseline and live `tools/list` manifests with canonical sorted-key SHA-256 hashing, drift badges, and `agentgate.lock.json` export.

## Local Verification

```bash
npm test
npm run audit:self
npm run check
```

## Deploying the Zero-Upload Web Workbench

The live workbench is deployed at https://agentgate-audit.randy-232.workers.dev from `web/` via `wrangler.jsonc` (`not_found_handling: "404-page"`). `.github/workflows/deploy-worker.yml` deploys automatically on pushes to `master` touching `web/**` or `wrangler.jsonc` once `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` repository secrets are set (and skips cleanly when unconfigured), or deploy via Wrangler once authenticated:

```bash
npx wrangler deploy
```

## Launch and Monetization

See [docs/LAUNCH-AND-MONETIZATION.md](docs/LAUNCH-AND-MONETIZATION.md) for the open-core distribution funnel, planned Team ($49/mo) and Org ($199/mo) commercial tiers, launch copy drafts, 20-control Application Launch Standard status, and rollback procedure.
