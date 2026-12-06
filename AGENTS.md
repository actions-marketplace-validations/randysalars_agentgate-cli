# AGENTS.md

Lean repository guide for AI CLI coding agents maintaining `agentgate-cli`.

## Architecture
- Pure Node.js ESM (`>=20`) with zero external runtime dependencies.
- `src/rules.js`: Command firewall, secret redaction, prompt injection, and MCP security rule registry.
- `src/audit.js`: Offline, symlink-safe, size-bounded directory and config security scanner.
- `src/lock.js`: Canonical SHA-256 MCP tool schema lockfile creator and rug-pull drift verifier.
- `src/formatters.js`: Text, JSON, SARIF 2.1.0, Markdown (`GITHUB_STEP_SUMMARY`), and offline HTML report formatters.
- `src/policy.js`: Deterministic command/tool policy evaluator, env secret sanitizer, and Claude `PreToolUse` hook formatter.
- `src/budget.js`: Atomic reserve-before-act spend, concurrency, call-count, and loop-detection circuit breaker.
- `src/approval.js`: HITL approval queue with SHA-256 `(toolName, args)` fingerprint binding, single-use consumption, and redaction.
- `src/ledger.js`: Tamper-evident SHA-256 hash-chained JSONL audit ledger and verifier.
- `src/proxy.js`: Live MCP JSON-RPC 2.0 firewall proxy supporting stdio, HTTP, and HITL approval endpoints.
- `bin/agentgate.js`: Executable CLI entry point (`audit`, `check`, `lock`, `verify-lock`, `ledger`, `proxy`, `approvals`, `run`).
- `action.yml`: Zero-dependency GitHub Marketplace composite action passing inputs strictly via `env:`.
- `.github/workflows/deploy-worker.yml`: Secret-guarded Cloudflare Workers deploy workflow for `web/`.
- `web/`: Zero-upload Cloudflare Workers static browser workbench (4 tabs, `CSP: connect-src 'none'`, zero external links).

## Verification Commands
```bash
npm test
npm run audit:self
npm run check
```

## Hard Guardrails
- Keep zero external runtime dependencies in `package.json`.
- Never log, return, or commit unredacted secrets or stack traces in production HTTP responses.
- Never interpolate `${{ inputs.* }}` or untrusted GitHub event fields directly into `run:` shell commands.
- Keep `web/` 100% self-contained with zero external scripts, fonts, or network requests.
- Never widen `web/_headers` CSP beyond `connect-src 'none'`.
- Run `npm run check` before committing any change.
