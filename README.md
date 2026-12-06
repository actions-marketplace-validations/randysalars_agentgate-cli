# agentgate-cli

Zero-dependency AI agent and MCP security firewall, reserve-before-act budget circuit breaker, schema lockfile guard, and zero-upload browser auditor.

## Why AgentGate Exists

Production autonomous coding agents and multi-agent swarms fail in predictable ways:
- Over-scoped credentials and missing command firewalls allow destructive mutations such as `DROP TABLE`, `TRUNCATE`, or cloud volume wipes.
- Unpinned MCP servers (`npx -y`) and poisoned tool descriptions introduce silent supply-chain and prompt-injection risks.
- Parallel swarm bursts and step-repetition loops overrun token budgets before alerting catches up.

AgentGate enforces deterministic guardrails outside the LLM context window with zero runtime dependencies.

## Security and Privacy Guarantees

- **100% Offline Static Audits:** `agentgate audit` makes zero network calls. Configs, schemas, and secrets never leave your machine.
- **Automatic Secret Redaction:** Audit snippets and hash-chained JSONL ledgers redact recognized keys and credentialed URIs before printing or writing.
- **Zero-Upload Browser Workbench:** `web/` ships with strict Cloudflare Workers static headers (`Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'none'`), zero external CDN scripts, and zero server uploads.
- **Zero Runtime Dependencies:** Pure Node.js ESM (`>=20`) using built-in modules only.

## Quick Start

Run directly with Node `>=20`:

```bash
# Audit MCP configs, agent settings, instruction docs, and workflows
node ./bin/agentgate.js audit . --fail-on high

# Output GitHub Code Scanning SARIF 2.1.0
node ./bin/agentgate.js audit . --sarif > agentgate.sarif

# Check a shell command against the destructive command firewall
node ./bin/agentgate.js check --command "DROP TABLE users;" --json

# Run as a Claude Code PreToolUse hook
node ./bin/agentgate.js check --command "npm test" --hook claude

# Generate a starter policy or Claude hook snippet
node ./bin/agentgate.js init-policy --out agentgate.policy.json
node ./bin/agentgate.js init-hook --target claude
```

## Full CLI Reference

```text
agentgate audit [dir] [--json] [--sarif] [--fail-on critical|high|medium|low|none] [--include-fixtures]
agentgate check --command "<cmd>" [--policy <file>] [--hook claude] [--json]
agentgate check --tool <name> [--args '<json>'] [--policy <file>] [--hook claude] [--json]
agentgate init-policy [--out agentgate.policy.json] [--force]
agentgate init-hook [--target claude]
agentgate lock <tools.json> [--out agentgate.lock.json] [--server <name>]
agentgate verify-lock <lockfile> <tools.json> [--json]
agentgate ledger verify <ledger.jsonl> [--json]
agentgate proxy --mode stdio --upstream-cmd <cmd> [--upstream-arg <arg>...] [--policy <file>] [--lock <file>] [--max-usd <n>] [--max-calls <n>] [--ledger <file>]
agentgate proxy --mode http [--host 127.0.0.1] [--port 8787] --upstream-url <url> [--auth-token-env <VAR>] [--policy <file>] [--lock <file>] [--max-usd <n>] [--max-calls <n>] [--ledger <file>]
agentgate run [--policy <file>] [--ledger <file>] -- <cmd...>
agentgate --help | --version
```

## Core Capabilities

### 1. Static Agent and MCP Security Auditor (`audit`)
Scans `.mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, `.claude/settings*.json`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and `.github/workflows/*.yml`:
- `AG-CRED-001`: Hardcoded API keys, cloud tokens, private keys, or password-bearing DB URIs.
- `AG-PERM-001`: Dangerous permission bypass flags (`--dangerously-skip-permissions`, `Bash(*)`, `autoApprove: ["*"]`).
- `AG-MCP-001`: Unpinned `npx -y` or `uvx` MCP runners without pinned versions.
- `AG-MCP-002`: Unencrypted `http://` remote MCP server endpoints.
- `AG-INJ-001`: Hidden Unicode bidirectional/zero-width characters and prompt-injection tool poisoning phrases.
- `AG-GOV-001`: Configured MCP/agent environments missing explicit deny or budget controls.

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

## Local Verification

```bash
npm test
npm run audit:self
npm run check
```

## Deploying the Zero-Upload Web Workbench

The `web/` directory is configured in `wrangler.jsonc` for Cloudflare Workers Static Assets (`not_found_handling: "404-page"`). Deploy through your standard Cloudflare Workers CI or Wrangler workflow once authenticated:

```bash
wrangler deploy
```

Note: This repository is tested locally and pushed to GitHub; deploying the public Worker requires Cloudflare credentials outside this coding environment.
