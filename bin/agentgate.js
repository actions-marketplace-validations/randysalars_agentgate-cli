#!/usr/bin/env node
/**
 * AgentGate CLI entry point.
 * Pure Node.js ESM, zero external dependencies.
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditDirectory } from '../src/audit.js';
import { ApprovalQueue, RelayApprovalClient } from '../src/approval.js';
import { BudgetGuard } from '../src/budget.js';
import {
  formatAuditHtml,
  formatAuditJson,
  formatAuditMarkdown,
  formatAuditSarif,
  formatAuditText,
} from '../src/formatters.js';
import { AuditLedger, verifyLedgerFile } from '../src/ledger.js';
import { createLockfile, verifyLockfile } from '../src/lock.js';
import {
  DEFAULT_POLICY,
  evaluateCommand,
  evaluateToolCall,
  formatClaudePreToolUseHook,
  loadPolicy,
  sanitizeEnv,
} from '../src/policy.js';
import { startHttpProxy, startStdioProxy } from '../src/proxy.js';
import { SEVERITY_RANK } from '../src/rules.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function getVersion() {
  try {
    const pkgPath = path.resolve(__dirname, '..', 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    return pkg.version || '0.1.0';
  } catch {
    return '0.1.0';
  }
}

function printHelp() {
  const version = getVersion();
  console.log(`agentgate v${version} - AI agent & MCP security firewall, auditor, and budget guard

Usage:
  agentgate audit [dir] [--json] [--sarif] [--markdown] [--html] [--out-json <file>] [--out-sarif <file>] [--out-markdown <file>] [--out-html <file>] [--github-summary] [--fail-on critical|high|medium|low|none] [--include-fixtures]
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
  agentgate --help | --version`);
}

function parseArgs(argv) {
  const dashDashIdx = argv.indexOf('--');
  const beforeDash = dashDashIdx === -1 ? argv : argv.slice(0, dashDashIdx);
  const afterDash = dashDashIdx === -1 ? [] : argv.slice(dashDashIdx + 1);

  const flags = {};
  const multiFlags = {};
  const positionals = [];

  const booleanFlags = new Set([
    'help',
    'version',
    'json',
    'sarif',
    'markdown',
    'html',
    'github-summary',
    'enable-approvals',
    'include-fixtures',
    'force',
  ]);
  const valueFlags = new Set([
    'fail-on',
    'out-json',
    'out-sarif',
    'out-markdown',
    'out-html',
    'policy',
    'hook',
    'command',
    'tool',
    'args',
    'out',
    'server',
    'target',
    'mode',
    'upstream-cmd',
    'upstream-arg',
    'lock',
    'max-usd',
    'max-calls',
    'ledger',
    'host',
    'port',
    'upstream-url',
    'auth-token-env',
    'approval-webhook',
    'approval-webhook-token-env',
    'approval-relay',
    'approval-relay-token-env',
    'url',
    'note',
    'actor',
  ]);

  for (let i = 0; i < beforeDash.length; i++) {
    const arg = beforeDash[i];
    if (arg === '-h') {
      flags.help = true;
      continue;
    }
    if (arg === '-v') {
      flags.version = true;
      continue;
    }
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        const key = arg.slice(2, eqIdx);
        const val = arg.slice(eqIdx + 1);
        flags[key] = val;
        if (!multiFlags[key]) multiFlags[key] = [];
        multiFlags[key].push(val);
      } else {
        const key = arg.slice(2);
        const next = beforeDash[i + 1];
        if (valueFlags.has(key)) {
          if (next === undefined) {
            throw new Error(`Flag --${key} requires a value`);
          }
          flags[key] = next;
          if (!multiFlags[key]) multiFlags[key] = [];
          multiFlags[key].push(next);
          i += 1;
        } else if (!booleanFlags.has(key) && next !== undefined && !next.startsWith('--')) {
          flags[key] = next;
          if (!multiFlags[key]) multiFlags[key] = [];
          multiFlags[key].push(next);
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(arg);
    }
  }

  return { flags, multiFlags, positionals, afterDash };
}

async function readStdinText() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function readJsonFile(filePath, label) {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`${label} file not found: ${resolved}`);
  }
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing to read symlink for ${label}: ${resolved}`);
  }
  return JSON.parse(fs.readFileSync(resolved, 'utf8'));
}

function loadOptionalPolicy(policyPath) {
  if (!policyPath || policyPath === true) return DEFAULT_POLICY;
  return loadPolicy(policyPath);
}

function combineEvaluations(a, b) {
  const rank = { deny: 3, require_approval: 2, allow: 1 };
  const primary = (rank[a.decision] || 0) >= (rank[b.decision] || 0) ? a : b;
  const matchedRules = [...(a.matchedRules || []), ...(b.matchedRules || [])];
  return {
    decision: primary.decision,
    reason: primary.reason,
    matchedRules,
  };
}

function writeOutputFileSafe(filePath, content, label) {
  const resolved = path.resolve(filePath);
  if (fs.existsSync(resolved) && fs.lstatSync(resolved).isSymbolicLink()) {
    throw new Error(`Refusing to write symlink for ${label}: ${resolved}`);
  }
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, `${content}\n`, 'utf8');
}

async function handleAudit(positionals, flags) {
  const targetDir = positionals[1] || '.';
  const failOn = typeof flags['fail-on'] === 'string' ? flags['fail-on'].toLowerCase() : 'high';
  const validLevels = new Set(['critical', 'high', 'medium', 'low', 'none']);
  if (!validLevels.has(failOn)) {
    throw new Error(`Invalid --fail-on level "${failOn}". Expected critical|high|medium|low|none.`);
  }

  const report = auditDirectory(targetDir, {
    includeFixtures: Boolean(flags['include-fixtures']),
  });
  const version = getVersion();

  if (typeof flags['out-json'] === 'string' && flags['out-json'].trim().length > 0) {
    writeOutputFileSafe(flags['out-json'].trim(), formatAuditJson(report), '--out-json');
  }
  if (typeof flags['out-sarif'] === 'string' && flags['out-sarif'].trim().length > 0) {
    writeOutputFileSafe(flags['out-sarif'].trim(), formatAuditSarif(report, { version }), '--out-sarif');
  }
  if (typeof flags['out-markdown'] === 'string' && flags['out-markdown'].trim().length > 0) {
    writeOutputFileSafe(flags['out-markdown'].trim(), formatAuditMarkdown(report), '--out-markdown');
  }
  if (typeof flags['out-html'] === 'string' && flags['out-html'].trim().length > 0) {
    writeOutputFileSafe(flags['out-html'].trim(), formatAuditHtml(report, { version }), '--out-html');
  }

  if (flags.json) {
    console.log(formatAuditJson(report));
  } else if (flags.sarif) {
    console.log(formatAuditSarif(report, { version }));
  } else if (flags.markdown) {
    console.log(formatAuditMarkdown(report));
  } else if (flags.html) {
    console.log(formatAuditHtml(report, { version }));
  } else {
    console.log(formatAuditText(report, { color: Boolean(process.stdout.isTTY) }));
  }

  if (flags['github-summary'] && process.env.GITHUB_STEP_SUMMARY && process.env.GITHUB_STEP_SUMMARY.trim().length > 0) {
    const summaryPath = path.resolve(process.env.GITHUB_STEP_SUMMARY.trim());
    if (fs.existsSync(summaryPath) && fs.lstatSync(summaryPath).isSymbolicLink()) {
      throw new Error(`Refusing to write symlink GITHUB_STEP_SUMMARY: ${summaryPath}`);
    }
    fs.mkdirSync(path.dirname(summaryPath), { recursive: true });
    fs.appendFileSync(summaryPath, `${formatAuditMarkdown(report)}\n`, 'utf8');
  }

  if (failOn !== 'none') {
    const threshold = SEVERITY_RANK[failOn];
    const breached = report.findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= threshold);
    if (breached) {
      process.exitCode = 1;
    }
  }
}

async function handleCheck(flags) {
  const policy = loadOptionalPolicy(flags.policy);
  if (flags.hook !== undefined && flags.hook !== 'claude') {
    throw new Error(`Unsupported --hook target "${flags.hook}". Expected "claude".`);
  }
  const hookMode = flags.hook === 'claude';
  let evaluation;

  if (typeof flags.command === 'string') {
    evaluation = evaluateCommand(flags.command, policy);
  } else if (typeof flags.tool === 'string') {
    let parsedArgs = {};
    if (typeof flags.args === 'string') {
      parsedArgs = JSON.parse(flags.args);
    }
    evaluation = evaluateToolCall(flags.tool, parsedArgs, policy);
  } else if (hookMode) {
    const rawStdin = await readStdinText();
    if (!rawStdin.trim()) {
      evaluation = {
        decision: 'deny',
        reason: 'Empty Claude PreToolUse hook payload on stdin',
        matchedRules: [{ id: 'HOOK-EMPTY-STDIN', action: 'deny', title: 'Empty stdin payload' }],
      };
    } else {
      let payload;
      try {
        payload = JSON.parse(rawStdin);
      } catch {
        payload = null;
      }
      if (!payload || typeof payload !== 'object') {
        evaluation = {
          decision: 'deny',
          reason: 'Invalid JSON in Claude PreToolUse hook payload',
          matchedRules: [{ id: 'HOOK-INVALID-JSON', action: 'deny', title: 'Invalid JSON payload' }],
        };
      } else {
        const toolName = payload.tool_name || payload.toolName || payload.name;
        const toolInput = payload.tool_input || payload.arguments || payload.args || {};
        if (typeof toolName === 'string' && toolName.trim()) {
          const toolEval = evaluateToolCall(toolName, toolInput, policy);
          if (/^(?:bash|shell|execute_command|terminal)$/i.test(toolName.trim()) && typeof toolInput?.command === 'string') {
            const cmdEval = evaluateCommand(toolInput.command, policy);
            evaluation = combineEvaluations(cmdEval, toolEval);
          } else {
            evaluation = toolEval;
          }
        } else if (typeof payload.command === 'string') {
          evaluation = evaluateCommand(payload.command, policy);
        } else {
          evaluation = {
            decision: 'deny',
            reason: 'Missing tool_name or command in hook payload',
            matchedRules: [{ id: 'HOOK-MISSING-TOOL', action: 'deny', title: 'Missing tool_name' }],
          };
        }
      }
    }
  } else {
    throw new Error('check requires --command "<cmd>", --tool <name>, or --hook claude with stdin JSON');
  }

  if (hookMode) {
    console.log(JSON.stringify(formatClaudePreToolUseHook(evaluation), null, 2));
    return;
  }

  if (flags.json) {
    console.log(JSON.stringify(evaluation, null, 2));
  } else {
    console.log(`[${evaluation.decision.toUpperCase()}] ${evaluation.reason}`);
    for (const rule of evaluation.matchedRules || []) {
      console.log(`  - ${rule.id || 'RULE'}: ${rule.title || ''}`);
    }
  }

  if (evaluation.decision !== 'allow') {
    process.exitCode = 2;
  }
}

function handleInitPolicy(flags) {
  const outPath = path.resolve(typeof flags.out === 'string' ? flags.out : 'agentgate.policy.json');
  if (fs.existsSync(outPath) && !flags.force) {
    throw new Error(`Policy file already exists: ${outPath} (pass --force to overwrite)`);
  }
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(DEFAULT_POLICY, null, 2)}\n`, 'utf8');
  console.log(`Wrote policy to ${outPath}`);
}

function handleInitHook(flags) {
  const target = typeof flags.target === 'string' ? flags.target.toLowerCase() : 'claude';
  if (target !== 'claude') {
    throw new Error(`Unsupported hook target "${target}". Supported: claude`);
  }
  const config = {
    hooks: {
      PreToolUse: [
        {
          matcher: '*',
          hooks: [
            {
              type: 'command',
              command: 'agentgate check --hook claude',
            },
          ],
        },
      ],
    },
  };
  console.log(JSON.stringify(config, null, 2));
}

function handleLock(positionals, flags) {
  const toolsFile = positionals[1];
  if (!toolsFile) {
    throw new Error('lock requires <tools.json> path');
  }
  const outPath = path.resolve(typeof flags.out === 'string' ? flags.out : 'agentgate.lock.json');
  const server = typeof flags.server === 'string' ? flags.server : 'default';
  const toolsInput = readJsonFile(toolsFile, 'tools');
  const lockfile = createLockfile(toolsInput, { server });
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(lockfile, null, 2)}\n`, 'utf8');
  console.log(`Locked ${lockfile.toolCount} tool(s) to ${outPath}`);
}

function handleVerifyLock(positionals, flags) {
  const lockPath = positionals[1];
  const toolsPath = positionals[2];
  if (!lockPath || !toolsPath) {
    throw new Error('verify-lock requires <lockfile> <tools.json>');
  }
  const lockfile = readJsonFile(lockPath, 'lockfile');
  const toolsInput = readJsonFile(toolsPath, 'tools');
  const result = verifyLockfile(lockfile, toolsInput);

  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else if (result.ok) {
    console.log(`OK: Verified ${result.summary.currentCount} tool(s) against lockfile with no drift or poisoning.`);
  } else {
    console.log(
      `FAILED: added=${result.summary.addedCount}, removed=${result.summary.removedCount}, modified=${result.summary.modifiedCount}, poisoning=${result.summary.poisoningCount}`,
    );
    for (const item of result.added) console.log(`  + Added tool: ${item.name}`);
    for (const item of result.removed) console.log(`  - Removed tool: ${item.name}`);
    for (const item of result.modified) console.log(`  ~ Modified tool: ${item.name}`);
    for (const item of result.poisoningFindings) console.log(`  ! Poisoning (${item.id}): ${item.title} [${item.source}]`);
  }

  if (!result.ok) {
    process.exitCode = 1;
  }
}

function handleLedger(positionals, flags) {
  const sub = positionals[1];
  const ledgerPath = positionals[2];
  if (sub !== 'verify' || !ledgerPath) {
    throw new Error('Usage: agentgate ledger verify <ledger.jsonl> [--json]');
  }
  const result = verifyLedgerFile(ledgerPath);
  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else if (result.ok) {
    console.log(`OK: Verified ${result.entriesChecked} ledger entry/entries with intact SHA-256 chain.`);
  } else {
    console.log(`FAILED: Checked ${result.entriesChecked} entry/entries, found ${result.errors.length} error(s):`);
    for (const err of result.errors) {
      console.log(`  - ${err}`);
    }
  }
  if (!result.ok) {
    process.exitCode = 1;
  }
}

async function handleProxy(flags, multiFlags) {
  const mode = typeof flags.mode === 'string' ? flags.mode.toLowerCase() : '';
  if (mode !== 'stdio' && mode !== 'http') {
    throw new Error('proxy requires --mode stdio or --mode http');
  }

  const policy = loadOptionalPolicy(flags.policy);
  const budgetOverrides = { ...policy.budget };
  if (flags['max-usd'] !== undefined) {
    const maxUsd = Number(flags['max-usd']);
    if (!Number.isFinite(maxUsd) || maxUsd <= 0) {
      throw new Error('Invalid --max-usd: expected positive number');
    }
    budgetOverrides.maxUsd = maxUsd;
  }
  if (flags['max-calls'] !== undefined) {
    const maxCalls = Number(flags['max-calls']);
    if (!Number.isInteger(maxCalls) || maxCalls <= 0) {
      throw new Error('Invalid --max-calls: expected positive integer');
    }
    budgetOverrides.maxCalls = maxCalls;
  }

  const budgetGuard = new BudgetGuard(budgetOverrides);
  const ledger = typeof flags.ledger === 'string' ? new AuditLedger(flags.ledger) : null;
  const lockfile = typeof flags.lock === 'string' ? readJsonFile(flags.lock, 'lockfile') : null;

  if (mode === 'stdio') {
    const upstreamCmd = typeof flags['upstream-cmd'] === 'string' ? flags['upstream-cmd'] : '';
    if (!upstreamCmd) {
      throw new Error('proxy --mode stdio requires --upstream-cmd <cmd>');
    }
    const upstreamArgs = multiFlags['upstream-arg'] || [];
    const proxy = startStdioProxy({
      upstreamCmd,
      upstreamArgs,
      policy,
      budgetGuard,
      ledger,
      lockfile,
    });

    const shutdown = async () => {
      await proxy.close();
      process.exit(0);
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
    proxy.child.once('exit', (code) => {
      process.exit(code ?? 0);
    });
    return;
  }

  const upstreamUrl = typeof flags['upstream-url'] === 'string' ? flags['upstream-url'] : '';
  if (!upstreamUrl) {
    throw new Error('proxy --mode http requires --upstream-url <url>');
  }
  const host = typeof flags.host === 'string' ? flags.host : '127.0.0.1';
  const port = flags.port !== undefined ? Number(flags.port) : 8787;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid --port: ${flags.port}`);
  }

  let authToken = null;
  if (typeof flags['auth-token-env'] === 'string') {
    const envVarName = flags['auth-token-env'];
    const tokenVal = process.env[envVarName];
    if (!tokenVal || tokenVal.trim().length === 0) {
      throw new Error(`Auth token environment variable "${envVarName}" is unset or empty`);
    }
    authToken = tokenVal;
  }

  let webhookToken = null;
  if (typeof flags['approval-webhook-token-env'] === 'string') {
    const envVarName = flags['approval-webhook-token-env'];
    const tokenVal = envVarName.trim().length > 0 ? process.env[envVarName] : '';
    if (!tokenVal || tokenVal.trim().length === 0) {
      throw new Error(
        `Approval webhook token environment variable "${envVarName}" is unset or empty`,
      );
    }
    webhookToken = tokenVal;
  }

  let relayToken = null;
  if (typeof flags['approval-relay-token-env'] === 'string') {
    const envVarName = flags['approval-relay-token-env'];
    const tokenVal = envVarName.trim().length > 0 ? process.env[envVarName] : '';
    if (!tokenVal || tokenVal.trim().length === 0) {
      throw new Error(
        `Approval relay token environment variable "${envVarName}" is unset or empty`,
      );
    }
    relayToken = tokenVal;
  }

  const relayUrl = typeof flags['approval-relay'] === 'string' ? flags['approval-relay'] : null;
  let approvalClient = null;
  if (relayUrl) {
    const effectiveRelayToken = relayToken || webhookToken;
    if (!effectiveRelayToken) {
      throw new Error('--approval-relay requires --approval-relay-token-env <VAR> (or --approval-webhook-token-env <VAR>)');
    }
    approvalClient = new RelayApprovalClient({ relayUrl, relayToken: effectiveRelayToken });
  }

  const enableApprovals =
    Boolean(flags['enable-approvals']) || typeof flags['approval-webhook'] === 'string' || Boolean(approvalClient);
  const webhookUrl =
    typeof flags['approval-webhook'] === 'string' ? flags['approval-webhook'] : null;
  const approvalQueue = !approvalClient && enableApprovals
    ? new ApprovalQueue({ webhookUrl, webhookToken })
    : null;

  const srv = await startHttpProxy({
    host,
    port,
    upstreamUrl,
    authToken,
    policy,
    budgetGuard,
    ledger,
    lockfile,
    approvalQueue,
    approvalClient,
    enableApprovals,
  });

  console.log(`AgentGate HTTP proxy listening on ${srv.url} -> ${upstreamUrl}`);
  if (enableApprovals && !approvalClient && !webhookUrl) {
    console.error(
      'Tip: Want Slack HITL approvals with hash-chained audit logs? Connect https://relay.salars.net via --approval-relay.',
    );
  }
  const shutdown = async () => {
    await srv.close();
    process.exit(0);
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

async function handleApprovals(positionals, flags) {
  const action = typeof positionals[1] === 'string' ? positionals[1].toLowerCase() : '';
  if (action !== 'list' && action !== 'approve' && action !== 'deny') {
    throw new Error(
      'Usage: agentgate approvals <list|approve|deny> [id] --url <http://127.0.0.1:8787> [--auth-token-env <VAR>] [--note "<text>"] [--json]',
    );
  }

  const rawUrl =
    typeof flags.url === 'string' && flags.url.trim().length > 0
      ? flags.url.trim()
      : 'http://127.0.0.1:8787';
  let baseUrl;
  try {
    baseUrl = new URL(rawUrl);
  } catch (err) {
    throw new Error(`Invalid --url "${rawUrl}": ${err.message}`);
  }
  if (baseUrl.protocol !== 'http:' && baseUrl.protocol !== 'https:') {
    throw new Error(`Unsupported --url protocol "${baseUrl.protocol}": expected http: or https:`);
  }

  const headers = { accept: 'application/json' };
  if (typeof flags['auth-token-env'] === 'string') {
    const envVarName = flags['auth-token-env'];
    const tokenVal = process.env[envVarName];
    if (!tokenVal || tokenVal.trim().length === 0) {
      throw new Error(`Auth token environment variable "${envVarName}" is unset or empty`);
    }
    headers.authorization = `Bearer ${tokenVal}`;
  }

  if (action === 'list') {
    const endpoint = new URL('/approvals', baseUrl);
    const res = await fetch(endpoint, { method: 'GET', headers });
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      throw new Error(data?.error || `Failed to list approvals (HTTP ${res.status})`);
    }
    if (flags.json) {
      console.log(JSON.stringify(data, null, 2));
      return;
    }
    const approvals = Array.isArray(data?.approvals) ? data.approvals : [];
    if (approvals.length === 0) {
      console.log('No approval tickets.');
      return;
    }
    for (const t of approvals) {
      console.log(
        `[${String(t.status || 'unknown').toUpperCase()}] ${t.id} tool=${t.toolName} expires=${t.expiresAt}${t.reason ? ` reason=${t.reason}` : ''}`,
      );
    }
    return;
  }

  const id = positionals[2];
  if (!id || typeof id !== 'string') {
    throw new Error(`approvals ${action} requires <id>`);
  }
  const endpoint = new URL(`/approvals/${encodeURIComponent(id)}/${action}`, baseUrl);
  const actor =
    typeof flags.actor === 'string' && flags.actor.trim().length > 0 ? flags.actor.trim() : 'operator';
  const note = typeof flags.note === 'string' ? flags.note : '';

  const res = await fetch(endpoint, {
    method: 'POST',
    headers: {
      ...headers,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ actor, note }),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    throw new Error(data?.error || `Failed to ${action} ticket ${id} (HTTP ${res.status})`);
  }

  if (flags.json) {
    console.log(JSON.stringify(data, null, 2));
  } else {
    const ticket = data?.ticket || {};
    console.log(`Approval ${ticket.id || id}: ${ticket.status || action} (${ticket.toolName || 'unknown'})`);
  }
}

async function handleRun(flags, afterDash) {
  if (!afterDash || afterDash.length === 0) {
    throw new Error('run requires a command after `--`, e.g. agentgate run -- npm test');
  }

  const policy = loadOptionalPolicy(flags.policy);
  const ledger = typeof flags.ledger === 'string' ? new AuditLedger(flags.ledger) : null;
  const cmdString = afterDash.join(' ');
  const evaluation = evaluateCommand(cmdString, policy);

  if (ledger) {
    ledger.append({
      event: 'cli_run',
      decision: evaluation.decision,
      tool: afterDash[0],
      args: { argv: afterDash },
      reason: evaluation.reason,
      metadata: { matchedRules: evaluation.matchedRules },
    });
  }

  if (evaluation.decision !== 'allow') {
    console.error(`[AgentGate ${evaluation.decision.toUpperCase()}] Blocked command: ${evaluation.reason}`);
    process.exitCode = 2;
    return;
  }

  const { env: cleanEnv } = sanitizeEnv(process.env, policy);
  await new Promise((resolve, reject) => {
    const child = spawn(afterDash[0], afterDash.slice(1), {
      env: cleanEnv,
      stdio: 'inherit',
    });
    child.once('error', reject);
    child.once('exit', (code, signal) => {
      if (signal) {
        process.exitCode = 1;
      } else {
        process.exitCode = code ?? 0;
      }
      resolve();
    });
  });
}

async function main() {
  const { flags, multiFlags, positionals, afterDash } = parseArgs(process.argv.slice(2));

  if (flags.version) {
    console.log(getVersion());
    return;
  }

  const cmd = positionals[0];
  if (flags.help || !cmd || cmd === 'help') {
    printHelp();
    return;
  }

  switch (cmd) {
    case 'audit':
      await handleAudit(positionals, flags);
      break;
    case 'check':
      await handleCheck(flags);
      break;
    case 'init-policy':
      handleInitPolicy(flags);
      break;
    case 'init-hook':
      handleInitHook(flags);
      break;
    case 'lock':
      handleLock(positionals, flags);
      break;
    case 'verify-lock':
      handleVerifyLock(positionals, flags);
      break;
    case 'ledger':
      handleLedger(positionals, flags);
      break;
    case 'proxy':
      await handleProxy(flags, multiFlags);
      break;
    case 'approvals':
      await handleApprovals(positionals, flags);
      break;
    case 'run':
      await handleRun(flags, afterDash);
      break;
    default:
      throw new Error(`Unknown command "${cmd}". Run "agentgate --help" for usage.`);
  }
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
