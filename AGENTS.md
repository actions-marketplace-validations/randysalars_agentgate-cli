# AGENTS.md

Lean repository guide for AI CLI coding agents maintaining `agentgate-cli`.

## Architecture
- Pure Node.js ESM (`>=20`) with zero external runtime dependencies.
- `src/rules.js`: Command firewall, secret redaction, prompt injection, and MCP security rule registry.
- `src/audit.js`: Offline, symlink-safe, size-bounded directory and config security scanner.
- `src/lock.js`: Canonical SHA-256 MCP tool schema lockfile creator and rug-pull drift verifier.
- `src/formatters.js`: Plain/ANSI text, JSON, and SARIF 2.1.0 report formatters.
- `src/policy.js`: Deterministic command/tool policy evaluator, env secret sanitizer, and Claude `PreToolUse` hook formatter.
- `src/budget.js`: Atomic reserve-before-act spend, concurrency, call-count, and loop-detection circuit breaker.
- `src/ledger.js`: Tamper-evident SHA-256 hash-chained JSONL audit ledger and verifier.
- `src/proxy.js`: Live MCP JSON-RPC 2.0 firewall proxy supporting stdio and HTTP modes.
- `bin/agentgate.js`: Executable CLI entry point.
- `web/`: Zero-upload Cloudflare Workers static browser auditor (`CSP: connect-src 'none'`, zero external CDN links).

## Verification Commands
```bash
npm test
npm run audit:self
npm run check
```

## Hard Guardrails
- Keep zero external runtime dependencies in `package.json`.
- Never log, return, or commit unredacted secrets or stack traces in production HTTP responses.
- Keep `web/` 100% self-contained with zero external scripts, fonts, or network requests.
- Never widen `web/_headers` CSP beyond `connect-src 'none'`.
- Run `npm run check` before committing any change.
