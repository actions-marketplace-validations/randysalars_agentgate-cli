import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditConfigContent } from '../src/audit.js';
import { BudgetGuard } from '../src/budget.js';
import { AuditLedger } from '../src/ledger.js';
import { DEFAULT_POLICY } from '../src/policy.js';
import { startStdioProxy } from '../src/proxy.js';
import { redactSecrets, scanToolText } from '../src/rules.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN_PATH = path.join(REPO_ROOT, 'bin', 'agentgate.js');

test('Stdio proxy commits notification tool calls without leaking concurrency and handles spawn errors', async () => {
  const budget = new BudgetGuard({
    maxUsd: 5.0,
    maxCalls: 20,
    maxConcurrent: 2,
    maxConsecutiveRepeats: 10,
    defaultCallCostUsd: 0.05,
  });

  const input = new PassThrough();
  const output = new PassThrough();
  const proxy = startStdioProxy({
    upstreamCmd: process.execPath,
    upstreamArgs: ['-e', 'process.stdin.resume();'],
    policy: DEFAULT_POLICY,
    budgetGuard: budget,
    input,
    output,
  });

  try {
    for (let i = 0; i < 5; i++) {
      input.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          method: 'tools/call',
          params: { name: 'notify_tool', arguments: { idx: i } },
        })}\n`,
      );
    }
    await new Promise((r) => setTimeout(r, 80));
    const status = budget.getStatus();
    assert.equal(status.activeConcurrent, 0, 'notifications must not leak concurrency slots');
    assert.equal(status.reservedUsd, 0, 'notifications must not leak reservedUsd');
    assert.equal(status.totalCalls, 5);
  } finally {
    await proxy.close();
  }

  // Invalid upstream command must not crash process with unhandled error
  const errIn = new PassThrough();
  const errOut = new PassThrough();
  const ledger = new AuditLedger();
  const badProxy = startStdioProxy({
    upstreamCmd: '/nonexistent/agentgate-missing-binary',
    upstreamArgs: [],
    policy: DEFAULT_POLICY,
    ledger,
    input: errIn,
    output: errOut,
  });
  await new Promise((r) => setTimeout(r, 80));
  await badProxy.close();
  assert.ok(ledger.entries.some((e) => e.event === 'proxy_upstream_error'));
});

test('AuditLedger redacts non-prefixed secrets by parent key name and refuses symlinks', (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentgate-ledger-sec-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const syntheticToken = ['rw', 'tok', 'AlphaBetaGammaDelta9876543210'].join('_');
  const ledger = new AuditLedger();
  const entry = ledger.append({
    event: 'tool_call',
    decision: 'allow',
    tool: 'deploy',
    args: { RAILWAY_TOKEN: syntheticToken, safeField: 'hello' },
    reason: 'Allowed',
  });

  assert.equal(entry.redactedArgs.safeField, 'hello');
  assert.ok(
    !JSON.stringify(entry).includes(syntheticToken),
    'Raw non-prefixed secret under sensitive key must be redacted',
  );
  assert.match(entry.redactedArgs.RAILWAY_TOKEN, /^\[REDACTED:/);

  const realFile = path.join(tmpDir, 'real.jsonl');
  fs.writeFileSync(realFile, '', 'utf8');
  const linkPath = path.join(tmpDir, 'link.jsonl');
  fs.symlinkSync(realFile, linkPath);

  assert.throws(() => new AuditLedger(linkPath), /symlink/i);
});

test('scanToolText redacts secrets before slicing around Unicode bidi chars and redacts HTTP basic auth URLs', () => {
  const fakeKey = ['sk', 'ant', 'api03', 'AlphaBetaGammaDelta9876543210XYZ'].join('-');
  const text = `hello \u202E ${fakeKey} trailing`;
  const findings = scanToolText(text, 'tool.description');
  assert.ok(findings.length >= 1);
  for (const f of findings) {
    assert.ok(!f.match.includes('AlphaBeta'), `Secret prefix leaked in snippet: ${f.match}`);
    assert.ok(!f.match.includes('api03'), `Secret prefix leaked in snippet: ${f.match}`);
  }

  const httpCredUrl = 'http://admin:SuperSecretPass99@mcp.example.com/sse';
  const redacted = redactSecrets(httpCredUrl);
  assert.ok(!redacted.includes('SuperSecretPass99'));
  assert.ok(redacted.includes('[REDACTED:http_password]'));
});

test('auditWorkflowYaml catches npx -y and npx --yes unpinned packages and duplicate MCP server keys', () => {
  const workflow = [
    'name: Agent Job',
    'on: push',
    'jobs:',
    '  run:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: npx -y @unpinned/helper',
    '      - run: npx --yes @another/mcp-tool',
  ].join('\n');

  const wfFindings = auditConfigContent('.github/workflows/agent.yml', workflow);
  const mcpFindings = wfFindings.filter((f) => f.id === 'AG-MCP-001');
  assert.equal(mcpFindings.length, 2, `Expected 2 AG-MCP-001 findings, got ${mcpFindings.length}`);
  assert.ok(mcpFindings.some((f) => f.title.includes('@unpinned/helper')));
  assert.ok(mcpFindings.some((f) => f.title.includes('@another/mcp-tool')));

  const dupSecret = ['tok', 'DupServerSecretValue1234567890'].join('_');
  const twoServers = JSON.stringify(
    {
      mcpServers: {
        serverA: { command: 'node', args: ['a.js'], env: { CUSTOM_TOKEN: dupSecret } },
        serverB: { command: 'node', args: ['b.js'], env: { CUSTOM_TOKEN: dupSecret } },
      },
      permissions: { deny: ['Bash(rm -rf *)'] },
    },
    null,
    2,
  );
  const dupFindings = auditConfigContent('.mcp.json', twoServers).filter((f) => f.id === 'AG-CRED-001');
  assert.equal(dupFindings.length, 2, 'Both servers with hardcoded CUSTOM_TOKEN must be flagged');
});

test('auditWorkflowYaml allows safe env: bindings for untrusted event fields while flagging inline run: interpolation', () => {
  const safeWorkflow = [
    'name: Safe Labeler',
    'on: pull_request',
    'permissions:',
    '  pull-requests: write',
    'jobs:',
    '  label:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - name: Check title safely',
    '        env:',
    '          PR_TITLE: ${{ github.event.pull_request.title }}',
    '        run: |',
    '          echo "$PR_TITLE"',
  ].join('\n');

  const safeInj = auditConfigContent('.github/workflows/safe.yml', safeWorkflow).filter(
    (f) => f.id === 'AG-INJ-001',
  );
  assert.equal(safeInj.length, 0, 'Safe env: binding should not trigger AG-INJ-001');

  const unsafeWorkflow = [
    'name: Unsafe Labeler',
    'on: pull_request',
    'permissions:',
    '  pull-requests: write',
    'jobs:',
    '  label:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - name: Inline interpolation',
    '        env:',
    '          SAFE_TITLE: ${{ github.event.pull_request.title }}',
    '        run: |',
    '          echo "${{ github.event.pull_request.title }}"',
  ].join('\n');

  const unsafeInj = auditConfigContent('.github/workflows/unsafe.yml', unsafeWorkflow).filter(
    (f) => f.id === 'AG-INJ-001',
  );
  assert.equal(unsafeInj.length, 1, 'Inline run: interpolation must still trigger AG-INJ-001');
});

test('CLI parseArgs handles -- values, rejects missing required values, and rejects unknown --hook targets', () => {
  // Value starting with -- must be parsed as the command value
  const out = execFileSync(
    process.execPath,
    [BIN_PATH, 'check', '--command', '--dangerously-skip-permissions', '--json'],
    { encoding: 'utf8' },
  );
  const parsed = JSON.parse(out);
  assert.equal(typeof parsed.decision, 'string');

  // Missing required flag value must exit non-zero
  assert.throws(() => {
    execFileSync(process.execPath, [BIN_PATH, 'audit', '--fail-on'], { stdio: 'pipe' });
  });

  // Unknown --hook value must exit non-zero
  assert.throws(() => {
    execFileSync(process.execPath, [BIN_PATH, 'check', '--command', 'npm test', '--hook', 'unknown'], {
      stdio: 'pipe',
    });
  });
});
