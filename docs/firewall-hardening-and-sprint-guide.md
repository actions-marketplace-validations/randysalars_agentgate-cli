# AgentGate Firewall Hardening and Sprint Guide

This guide documents rule-by-rule remediation for all six `AG-*` static audit rules, live runtime firewall deployment (`PreToolUse`, stdio and HTTP MCP proxy, SHA-256 `agentgate.lock.json` verification, `BudgetGuard` reserve-before-act circuit breaker, and HITL approvals), and fixed-scope B2B hardening sprint options via [AgentOps Kit](https://agentops-kit.randy-232.workers.dev).

## 1. Static Audit Rule Remediation (`agentgate audit`)

Run the offline static auditor across your repository and fail CI on high or critical findings:

```bash
node ./bin/agentgate.js audit . --fail-on high
```

Supported report formats include `--json`, `--sarif`, `--markdown`, `--html`, and `--github-summary`.

### `AG-CRED-001`: Hardcoded Credentials (`critical`, `secrets`)

- **What triggers it:** Plaintext API keys, cloud tokens, private keys, password-bearing database URIs, or literal secret values (16+ characters under sensitive keys such as `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY`, `AUTH`, `CREDENTIAL`, `PRIVATE_KEY`, `ACCESS_KEY`, `DATABASE_URL`, or `CONNECTION_STRING`) in `.mcp.json`, Claude/Cursor settings, instruction docs (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`), or `.github/workflows/*.yml`.
- **Remediation steps:**
  1. Rotate every exposed key, token, or database password at the provider before rewriting files.
  2. Replace literal values in MCP `env` or `headers` maps with environment variable references such as `"${API_KEY}"` or a secret manager lookup.
  3. Move workflow secrets to GitHub Actions Secrets and reference them as `${{ secrets.SECRET_NAME }}`.
  4. Verify zero secret findings remain with `node ./bin/agentgate.js audit . --fail-on critical`.

### `AG-PERM-001`: Unsafe Permission Bypasses (`critical`, `permissions`)

- **What triggers it:** Flags or settings that disable approval prompts or grant unrestricted shell access, including `--dangerously-skip-permissions`, `bypassPermissions`, `dangerouslySkipPermissions: true`, `autoApprove: true`, `autoApprove: ["*"]`, `Bash(*)`, `Shell(*)`, or bare `Bash` in configs, non-prohibition lines of instruction docs, or workflows.
- **Remediation steps:**
  1. Remove `--dangerously-skip-permissions`, `bypassPermissions`, and `autoApprove: true` or `["*"]` from `.claude/settings*.json`, `.mcp.json`, instruction docs, and CI steps.
  2. Replace wildcard `Bash(*)` and `Shell(*)` grants with scoped allowlist entries (for example `Bash(npm test:*)`) paired with explicit `permissions.deny` entries.
  3. Enforce runtime command gating with `agentgate check --hook claude` or `agentgate run --policy agentgate.policy.json -- <cmd...>`.

### `AG-MCP-001`: Unpinned Dynamic MCP Runners (`high`, `supply-chain`)

- **What triggers it:** `npx` invocations missing an exact semver version (such as `npx -y @org/mcp-server` or `@latest`) or `uvx` invocations missing an exact version pin (`pkg==1.2.3` or `pkg@1.2.3`) in MCP server definitions or workflows.
- **Remediation steps:**
  1. Pin every `npx` server package to an exact semver (`@scope/pkg@1.2.3`) and every `uvx` package to an exact version (`pkg==1.2.3`), or install locally from a committed lockfile.
  2. Export the server's `tools/list` payload to `tools.json` and pin tool definitions with `node ./bin/agentgate.js lock tools.json --out agentgate.lock.json --server <name>`.
  3. Enforce `agentgate.lock.json` in CI (`agentgate verify-lock`) and in the live proxy (`--lock agentgate.lock.json`).

### `AG-MCP-002`: Plaintext `http://` Remote MCP Endpoints (`high`, `transport`)

- **What triggers it:** Non-localhost `http://` URLs in MCP server `url`, `serverUrl`, `baseUrl`, `endpoint`, `httpUrl`, `sseUrl`, or runner arguments. Local loopback hosts (`localhost`, `127.0.0.1`, and `[::1]`) are permitted for local development.
- **Remediation steps:**
  1. Change remote MCP endpoints to `https://` with valid TLS termination.
  2. If a local-only server must speak plain HTTP, bind it strictly to `127.0.0.1` and place `agentgate proxy --mode http` in front of it.

### `AG-INJ-001`: Prompt Injection, Hidden Unicode, and Untrusted Workflow Inputs (`critical` or `high`, `prompt-injection`)

- **What triggers it:** Hidden Unicode bidirectional or zero-width control characters, tool-poisoning or exfiltration phrases in JSON strings, instruction markdown, or workflow YAML, and direct interpolation of untrusted GitHub event fields (`github.event.issue.title`, `issue.body`, `pull_request.title`, `pull_request.body`, `comment.body`, `review.body`, `head_commit.message`, `commits[*].message`, `discussion.title`, `discussion.body`) inside `${{ ... }}` in workflows.
- **Remediation steps:**
  1. Remove hidden Unicode bidi/zero-width characters and suspicious prompt directives from `.mcp.json`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and workflow files.
  2. In `.github/workflows/*.yml`, assign untrusted `github.event.*` values to an intermediate `env:` key before referencing them in `run:` scripts or agent prompts.
  3. Keep `firewall.blockPromptInjection: true` and `firewall.scanToolArguments: true` enabled in `agentgate.policy.json`, and verify `tools/list` responses against `agentgate.lock.json`.

### `AG-GOV-001`: Missing Explicit Governance Controls (`medium`, `governance`)

- **What triggers it:** Recognized agent or MCP configuration files defining servers or tools without any explicit deny list (`permissions.deny`, `deny`, `deniedTools`, `disallowedTools`, `blockedTools`, `disabledTools`), budget cap (`budget`, `maxCost`, `maxSpend`, `maxCalls`), or approval policy (`requireApproval`, `approval`, `rules`, `policy`).
- **Remediation steps:**
  1. Add a non-empty `permissions.deny` list to `.claude/settings.json` or your agent config covering destructive tools and sensitive commands.
  2. Generate a starter policy with `node ./bin/agentgate.js init-policy --out agentgate.policy.json` and pass `--policy agentgate.policy.json` to `check`, `run`, and `proxy`.

## 2. Live Runtime Firewall Controls

Static audits prevent misconfigurations before commit. Runtime controls enforce deterministic guardrails outside the LLM context window during execution.

### 2.1 Claude Code `PreToolUse` Hook (`check --hook claude`, `init-hook`)

Generate the hook configuration snippet and add it to `.claude/settings.json`:

```bash
node ./bin/agentgate.js init-hook --target claude
```

Test shell commands and tool calls against the destructive command firewall (`DROP TABLE`, `TRUNCATE`, unbounded `DELETE FROM`, `volumeDelete`, `wrangler delete`, `terraform destroy`, `curl | sh`, force pushes) with native Claude Code `PreToolUse` JSON output:

```bash
node ./bin/agentgate.js check --command "npm test" --policy agentgate.policy.json --hook claude
node ./bin/agentgate.js check --tool deploy_prod --args '{"env":"prod"}' --policy agentgate.policy.json --hook claude
```

AgentGate maps policy decisions (`allow`, `require_approval`, `deny`) to `hookSpecificOutput.permissionDecision` values (`allow`, `ask`, `deny`). For wrapped CLI execution that also strips sensitive environment variables (`DATABASE_URL`, `STRIPE_*`, `RAILWAY_*`, `OPENAI_*`, `AWS_*`) before spawning child processes, use:

```bash
node ./bin/agentgate.js run --policy agentgate.policy.json --ledger agentgate-ledger.jsonl -- npm test
```

### 2.2 Stdio and HTTP MCP Firewall Proxy (`proxy`, `approvals`, `agentgate-relay`)

Wrap local stdio MCP servers to sanitize child environment variables, enforce policy rules, check `tools/list`, and track budgets:

```bash
node ./bin/agentgate.js proxy --mode stdio \
  --upstream-cmd npx --upstream-arg "@modelcontextprotocol/server-filesystem@0.6.2" --upstream-arg "/workspace" \
  --policy agentgate.policy.json \
  --lock agentgate.lock.json \
  --max-usd 5 \
  --max-calls 100 \
  --ledger agentgate-ledger.jsonl
```

For remote HTTP MCP servers requiring Human-in-the-Loop (HITL) approvals on `require_approval` rules, start the HTTP proxy with either the local approval queue and webhook notifications or the companion Cloudflare Workers Slack relay ([agentgate-relay](https://github.com/randysalars/agentgate-relay)):

```bash
# Option A: Local HITL approval queue with optional HTTPS webhook notification
export AGENTGATE_PROXY_TOKEN="replace-with-runtime-token"
export APPROVAL_WEBHOOK_TOKEN="replace-with-webhook-secret"
node ./bin/agentgate.js proxy --mode http --host 127.0.0.1 --port 8787 \
  --upstream-url https://mcp.example.internal/rpc \
  --auth-token-env AGENTGATE_PROXY_TOKEN \
  --policy agentgate.policy.json \
  --lock agentgate.lock.json \
  --enable-approvals \
  --approval-webhook https://ops.example.internal/agentgate-webhook \
  --approval-webhook-token-env APPROVAL_WEBHOOK_TOKEN \
  --ledger agentgate-ledger.jsonl

# Option B: Synchronized Slack HITL relay via agentgate-relay
export RELAY_API_TOKEN="replace-with-relay-bearer-secret"
node ./bin/agentgate.js proxy --mode http --host 127.0.0.1 --port 8787 \
  --upstream-url https://mcp.example.internal/rpc \
  --auth-token-env AGENTGATE_PROXY_TOKEN \
  --policy agentgate.policy.json \
  --lock agentgate.lock.json \
  --approval-relay https://your-agentgate-relay.workers.dev \
  --approval-relay-token-env RELAY_API_TOKEN \
  --ledger agentgate-ledger.jsonl
```

When a `tools/call` requires approval, the proxy returns JSON-RPC error `-32005` with a redacted single-use ticket ID bound to a SHA-256 `(toolName, args)` fingerprint. Operators inspect and resolve pending tickets from the CLI:

```bash
node ./bin/agentgate.js approvals list --url http://127.0.0.1:8787 --auth-token-env AGENTGATE_PROXY_TOKEN
node ./bin/agentgate.js approvals approve <ticket-id> --url http://127.0.0.1:8787 --auth-token-env AGENTGATE_PROXY_TOKEN --note "Verified target environment"
node ./bin/agentgate.js approvals deny <ticket-id> --url http://127.0.0.1:8787 --auth-token-env AGENTGATE_PROXY_TOKEN --note "Rejected unsafe mutation"
```

Verify the hash-chained audit ledger (`GENESIS` -> `prevHash` -> `entryHash`) at any time:

```bash
node ./bin/agentgate.js ledger verify agentgate-ledger.jsonl
```

### 2.3 SHA-256 MCP Tool Schema Lockfile (`lock`, `verify-lock`)

`agentgate lock` normalizes each tool into `{ name, description, inputSchema }`, serializes it with deterministic sorted-key JSON canonicalization, and stores `sha256`, `descriptionHash`, and `schemaHash` per tool in `agentgate.lock.json`:

```bash
node ./bin/agentgate.js lock tools.json --out agentgate.lock.json --server prod-mcp
node ./bin/agentgate.js verify-lock agentgate.lock.json tools.json --json
```

`verify-lock` exits non-zero on any added, removed, or modified tool or any poisoning pattern inside descriptions or nested `inputSchema` strings. When `--lock agentgate.lock.json` is passed to `agentgate proxy`, every upstream `tools/list` response is verified live and rejected with JSON-RPC error `-32004` on drift or poisoning.

### 2.4 Reserve-Before-Act Budget and Loop Breaker (`BudgetGuard`)

`BudgetGuard` executes a synchronous `reserve()` check before any upstream MCP call is dispatched, preventing parallel swarm bursts from racing past spend or concurrency limits:

| Control | Policy Field | Default | Rejection Code | Behavior |
| --- | --- | --- | --- | --- |
| Emergency Kill Switch | `tripStopSwitch()` | `false` | `STOP_SWITCH` | Blocks all subsequent reservations until `resetStopSwitch()` is called. |
| Concurrency Cap | `budget.maxConcurrent` | `4` | `CONCURRENCY_LIMIT` | Limits simultaneous in-flight tool reservations. |
| Call Count Cap | `budget.maxCalls` | `100` | `CALL_LIMIT` | Caps total tool calls across the proxy session. |
| Spend Ceiling | `budget.maxUsd` | `5.0` | `BUDGET_EXCEEDED` | Checks `spentUsd + reservedUsd + cost <= maxUsd` using `budget.toolCosts[toolName]` or `budget.defaultCallCostUsd` (`0.05`). |
| Loop Circuit Breaker | `budget.maxConsecutiveRepeats` | `3` | `LOOP_DETECTED` | Halts identical consecutive `SHA-256(canonicalize({ toolName, args }))` repeats and alternating 2-step `A -> B -> A -> B` cycles. |

On upstream completion, `commit()` converts reserved USD into `spentUsd`. If an upstream call errors or aborts, `release()` frees the concurrency slot, call count, reserved USD, and trailing signature entry.

## 3. Fixed-Scope B2B Sprint Escalation and Commercial Tiers

Teams that need rapid hands-on remediation or turnkey MCP/agent hardening can engage directly through the live Stripe offers on [AgentOps Kit](https://agentops-kit.randy-232.workers.dev), alongside the planned hosted Team and Org control plane tiers described in [docs/LAUNCH-AND-MONETIZATION.md](LAUNCH-AND-MONETIZATION.md).

| Offer / Tier | Pricing | Availability | Scope and Deliverables |
| --- | --- | --- | --- |
| **Rescue** | `$399` one-time | Live via [AgentOps Kit](https://agentops-kit.randy-232.workers.dev) | Fast triage and emergency remediation for active credential exposure (`AG-CRED-001`), dangerous bypass flags (`AG-PERM-001`), or broken MCP/agent guardrails. |
| **AI Agent & MCP Hardening Sprint** | `$1,500` (`$750` upfront / `$750` on final PR) | Live via [AgentOps Kit](https://agentops-kit.randy-232.workers.dev) | Fixed-scope hands-on sprint delivering hardened `.mcp.json` and agent configs, `agentgate.policy.json`, `PreToolUse` / `proxy` firewall setup, SHA-256 `agentgate.lock.json` pinning, `BudgetGuard` caps, CI SARIF gates, and HITL approval wiring via PR. |
| **Care Retainer** | `$450/mo` | Live via [AgentOps Kit](https://agentops-kit.randy-232.workers.dev) | Ongoing monthly policy tuning, MCP lockfile re-pinning, new rule updates, and drift or audit-ledger review. |
| **Team (Hosted Control Plane)** | `$49/mo` | Planned (see [LAUNCH-AND-MONETIZATION.md](LAUNCH-AND-MONETIZATION.md)) | Hosted Slack and Linear HITL approval relay, versioned organization policy bundles, and nightly cross-repo MCP schema drift monitoring. |
| **Org (Hosted Control Plane)** | `$199/mo` | Planned (see [LAUNCH-AND-MONETIZATION.md](LAUNCH-AND-MONETIZATION.md)) | Everything in Team plus immutable hosted compliance audit ledger retention, SSO/RBAC access control, and SIEM export. |

## 4. Verification Checklist After Hardening

Run these checks after applying remediations and before merging:

```bash
node ./bin/agentgate.js audit . --fail-on high
node ./bin/agentgate.js verify-lock agentgate.lock.json tools.json
node ./bin/agentgate.js check --command "npm test" --policy agentgate.policy.json --hook claude
npm run check
npm test
```
