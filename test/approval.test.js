import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { ApprovalQueue, computeApprovalFingerprint, validateWebhookUrl } from '../src/approval.js';
import { AuditLedger, verifyLedgerLines } from '../src/ledger.js';
import { validatePolicy } from '../src/policy.js';
import { startHttpProxy } from '../src/proxy.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN_PATH = path.join(REPO_ROOT, 'bin', 'agentgate.js');

function makeSyntheticAnthropicKey() {
  return ['sk', 'ant', 'api03', '0'.repeat(32)].join('-');
}

function makeSyntheticGithubToken() {
  return ['ghp', 'XyZ9876543210AbCdEfGhIjKlMnOpQr'].join('_');
}

function makeSyntheticRailwayToken() {
  return ['rw', 'tok', 'opaqueValueWithoutPrefix987654'].join('_');
}

function makeSyntheticDbUri() {
  const pass = ['Sup3rS3cret', 'DbPass', '42'].join('_');
  return {
    pass,
    uri: `postgres://deploy_user:${pass}@db.internal.local:5432/prod`,
  };
}

async function runCli(args, options = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [BIN_PATH, ...args], {
      cwd: options.cwd || REPO_ROOT,
      env: options.env || process.env,
      encoding: 'utf8',
      maxBuffer: 4 * 1024 * 1024,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return {
      code: typeof err.code === 'number' ? err.code : 1,
      stdout: err.stdout || '',
      stderr: err.stderr || '',
    };
  }
}

test('ApprovalQueue creates pending ticket with redacted secret patterns and sensitive key names', () => {
  const anthropicKey = makeSyntheticAnthropicKey();
  const ghToken = makeSyntheticGithubToken();
  const railwayToken = makeSyntheticRailwayToken();
  const { pass: dbPass, uri: dbUri } = makeSyntheticDbUri();

  const queue = new ApprovalQueue({ ttlMs: 60_000 });
  const ticket = queue.create({
    toolName: 'prod_deploy',
    args: {
      service: 'api-gateway',
      RAILWAY_TOKEN: railwayToken,
      nested: {
        api_key: ghToken,
        notes: `Deploy with ${anthropicKey} and ${dbUri}`,
        placeholder: '${SAFE_ENV_REF}',
      },
    },
    reason: `Matched rule with token ${anthropicKey}`,
    matchedRules: [{ id: 'RULE-1', detail: `token=${anthropicKey}` }],
  });

  assert.match(ticket.id, /^apr_[0-9a-f]{16}$/);
  assert.equal(ticket.status, 'pending');
  assert.equal(ticket.toolName, 'prod_deploy');
  assert.match(ticket.fingerprint, /^[0-9a-f]{64}$/);
  assert.equal(ticket.decidedAt, null);
  assert.equal(ticket.consumedAt, null);

  assert.equal(ticket.redactedArgs.RAILWAY_TOKEN, '[REDACTED:railway_token]');
  assert.equal(ticket.redactedArgs.nested.api_key, '[REDACTED:api_key]');
  assert.equal(ticket.redactedArgs.nested.placeholder, '${SAFE_ENV_REF}');
  assert.equal(ticket.redactedArgs.service, 'api-gateway');

  const serialized = JSON.stringify(ticket);
  assert.equal(serialized.includes(anthropicKey), false, 'Anthropic key must be redacted');
  assert.equal(serialized.includes(ghToken), false, 'GitHub token must be redacted');
  assert.equal(serialized.includes(railwayToken), false, 'RAILWAY_TOKEN value must be redacted');
  assert.equal(serialized.includes(dbPass), false, 'DB URI password must be redacted');
});

test('ApprovalQueue validates webhookUrl schemes and hosts', () => {
  assert.throws(() => new ApprovalQueue({ webhookUrl: 'file:///tmp/hook.json' }), /Invalid webhookUrl/i);
  assert.throws(() => new ApprovalQueue({ webhookUrl: 'ftp://hooks.example.com/hook' }), /Invalid webhookUrl/i);
  assert.throws(() => new ApprovalQueue({ webhookUrl: 'http://evil.example/hook' }), /Invalid webhookUrl/i);
  assert.throws(() => new ApprovalQueue({ webhookUrl: '   ' }), /Invalid webhookUrl/i);
  assert.throws(() => new ApprovalQueue({ webhookUrl: 'not a url' }), /Invalid webhookUrl/i);

  const httpsQueue = new ApprovalQueue({ webhookUrl: 'https://hooks.example.com/approve' });
  assert.equal(httpsQueue.webhookUrl, 'https://hooks.example.com/approve');

  const loopbackQueue = new ApprovalQueue({ webhookUrl: 'http://127.0.0.1:9999/webhook' });
  assert.equal(loopbackQueue.webhookUrl, 'http://127.0.0.1:9999/webhook');

  const localhostQueue = new ApprovalQueue({ webhookUrl: 'http://localhost:9999/webhook' });
  assert.equal(localhostQueue.webhookUrl, 'http://localhost:9999/webhook');

  const httpsLoopbackQueue = new ApprovalQueue({ webhookUrl: 'https://127.0.0.1:9999/webhook' });
  assert.equal(httpsLoopbackQueue.webhookUrl, 'https://127.0.0.1:9999/webhook');

  const httpsLocalhostQueue = new ApprovalQueue({ webhookUrl: 'https://localhost:9999/webhook' });
  assert.equal(httpsLocalhostQueue.webhookUrl, 'https://localhost:9999/webhook');

  const relayUrl = validateWebhookUrl('https://agentgate-relay.randy-232.workers.dev/v1/approvals');
  assert.equal(relayUrl, 'https://agentgate-relay.randy-232.workers.dev/v1/approvals');
  assert.equal(validateWebhookUrl('https://172.32.0.1/hook'), 'https://172.32.0.1/hook');

  const blockedPrivateAndMetadataUrls = [
    'https://169.254.169.254/latest/meta-data/',
    'https://10.0.0.1/hook',
    'https://172.16.0.1/hook',
    'https://192.168.1.1/hook',
    'https://0.0.0.0/hook',
    'https://100.64.0.1/hook',
    'https://metadata.google.internal/hook',
    'https://relay.internal/hook',
    'https://printer.local/hook',
    'https://[::]/hook',
    'https://[fc00::1]/hook',
    'https://[fe80::1]/hook',
    'https://[::ffff:169.254.169.254]/hook',
  ];
  for (const blockedUrl of blockedPrivateAndMetadataUrls) {
    assert.throws(() => validateWebhookUrl(blockedUrl), /Invalid webhookUrl/i, `Expected rejection for ${blockedUrl}`);
    assert.throws(() => new ApprovalQueue({ webhookUrl: blockedUrl }), /Invalid webhookUrl/i);
  }
});

test('ApprovalQueue dispatches redacted JSON webhook and survives network errors', async () => {
  const anthropicKey = makeSyntheticAnthropicKey();
  const railwayToken = makeSyntheticRailwayToken();
  const capturedCalls = [];

  const mockFetch = async (url, init) => {
    capturedCalls.push({ url, init });
    return { ok: true, status: 200 };
  };

  const queue = new ApprovalQueue({
    webhookUrl: 'https://hooks.example.com/agentgate',
    fetchImpl: mockFetch,
  });

  const ticket = queue.create({
    toolName: 'prod_deploy',
    args: {
      RAILWAY_TOKEN: railwayToken,
      header: `Bearer ${anthropicKey}`,
    },
    reason: `Approval needed for ${anthropicKey}`,
  });

  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(capturedCalls.length, 1);
  assert.equal(capturedCalls[0].url, 'https://hooks.example.com/agentgate');
  assert.equal(capturedCalls[0].init.method, 'POST');
  assert.equal(capturedCalls[0].init.headers['content-type'], 'application/json');
  assert.equal(capturedCalls[0].init.headers.authorization, undefined);

  const rawBody = capturedCalls[0].init.body;
  assert.equal(rawBody.includes(anthropicKey), false, 'Webhook body must not leak Anthropic key');
  assert.equal(rawBody.includes(railwayToken), false, 'Webhook body must not leak RAILWAY_TOKEN');

  const parsedBody = JSON.parse(rawBody);
  assert.equal(parsedBody.id, ticket.id);
  assert.equal(parsedBody.toolName, 'prod_deploy');
  assert.equal(parsedBody.status, 'pending');
  assert.equal(parsedBody.redactedArgs.RAILWAY_TOKEN, '[REDACTED:railway_token]');
  assert.deepEqual(parsedBody.args, parsedBody.redactedArgs);
  assert.deepEqual(parsedBody.matchedRules, []);

  // Failing webhook fetch must never throw synchronously or cause unhandled rejection
  const failingQueue = new ApprovalQueue({
    webhookUrl: 'http://127.0.0.1:9999/down',
    fetchImpl: async () => {
      throw new Error('ECONNREFUSED');
    },
  });

  const ticket2 = failingQueue.create({
    toolName: 'prod_deploy',
    args: { env: 'prod' },
    reason: 'deploy',
  });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(ticket2.status, 'pending');
});

test('ApprovalQueue with webhookToken sends Bearer auth and agentgate-relay compatible redacted payload', async () => {
  const anthropicKey = makeSyntheticAnthropicKey();
  const railwayToken = makeSyntheticRailwayToken();
  const relayToken = ['relay', 'bearer', 'token', '998877'].join('-');
  const capturedCalls = [];

  const queue = new ApprovalQueue({
    webhookUrl: 'https://agentgate-relay.randy-232.workers.dev/v1/approvals',
    webhookToken: `  ${relayToken}  `,
    fetchImpl: async (url, init) => {
      capturedCalls.push({ url, init });
      return { ok: true, status: 201 };
    },
  });

  const ticket = queue.create({
    toolName: 'prod_deploy',
    args: {
      service: 'api-gateway',
      RAILWAY_TOKEN: railwayToken,
      note: `using ${anthropicKey}`,
    },
    reason: `Matched approval rule for ${anthropicKey}`,
    matchedRules: [{ id: 'RULE-DEPLOY', action: 'require_approval', detail: `token=${anthropicKey}` }],
  });

  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(capturedCalls.length, 1);
  assert.equal(capturedCalls[0].url, 'https://agentgate-relay.randy-232.workers.dev/v1/approvals');
  assert.equal(capturedCalls[0].init.method, 'POST');
  assert.equal(capturedCalls[0].init.headers['content-type'], 'application/json');
  assert.equal(capturedCalls[0].init.headers.authorization, `Bearer ${relayToken}`);

  const rawBody = capturedCalls[0].init.body;
  assert.equal(rawBody.includes(anthropicKey), false, 'Webhook body must redact Anthropic key');
  assert.equal(rawBody.includes(railwayToken), false, 'Webhook body must redact RAILWAY_TOKEN');

  const payload = JSON.parse(rawBody);
  assert.equal(payload.id, ticket.id);
  assert.equal(payload.toolName, 'prod_deploy');
  assert.equal(payload.status, 'pending');
  assert.equal(payload.expiresAt, ticket.expiresAt);
  assert.equal(payload.reason.includes(anthropicKey), false);
  assert.equal(payload.redactedArgs.service, 'api-gateway');
  assert.equal(payload.redactedArgs.RAILWAY_TOKEN, '[REDACTED:railway_token]');
  assert.deepEqual(payload.args, payload.redactedArgs);
  assert.equal(Array.isArray(payload.matchedRules), true);
  assert.equal(payload.matchedRules.length, 1);
  assert.equal(payload.matchedRules[0].id, 'RULE-DEPLOY');
  assert.equal(payload.matchedRules[0].detail.includes(anthropicKey), false);
});

test('CLI proxy fails closed when --approval-webhook-token-env points to an unset or empty env var', async () => {
  const cleanEnv = { ...process.env };
  delete cleanEnv.MISSING_VAR;

  const missingRes = await runCli(
    [
      'proxy',
      '--mode',
      'http',
      '--upstream-url',
      'https://mcp.example.com/rpc',
      '--approval-webhook-token-env',
      'MISSING_VAR',
    ],
    { env: cleanEnv },
  );
  assert.notEqual(missingRes.code, 0);
  assert.match(missingRes.stderr, /MISSING_VAR/);
  assert.match(missingRes.stderr, /unset or empty/i);

  const emptyRes = await runCli(
    [
      'proxy',
      '--mode',
      'http',
      '--upstream-url',
      'https://mcp.example.com/rpc',
      '--approval-webhook-token-env',
      'EMPTY_RELAY_TOKEN',
    ],
    { env: { ...cleanEnv, EMPTY_RELAY_TOKEN: '   ' } },
  );
  assert.notEqual(emptyRes.code, 0);
  assert.match(emptyRes.stderr, /EMPTY_RELAY_TOKEN/);
  assert.match(emptyRes.stderr, /unset or empty/i);
});

test('ApprovalQueue enforces single-use anti-replay, parameter binding, TTL expiration, and denial', async () => {
  const queue = new ApprovalQueue({ ttlMs: 10_000 });

  // 1. Canonical fingerprint matches reordered JSON keys
  const argsA = { b: 2, a: 1, nested: { y: true, x: 'ok' } };
  const argsReordered = { nested: { x: 'ok', y: true }, a: 1, b: 2 };
  assert.equal(
    computeApprovalFingerprint('prod_deploy', argsA),
    computeApprovalFingerprint('prod_deploy', argsReordered),
  );

  const t1 = queue.create({
    toolName: 'prod_deploy',
    args: argsA,
    reason: 'Require approval for prod_deploy',
  });

  // Cannot consume while still pending
  const pendingConsume = queue.consume(t1.id, { toolName: 'prod_deploy', args: argsA });
  assert.equal(pendingConsume.ok, false);
  assert.match(pendingConsume.reason, /pending/i);

  const approved = queue.approve(t1.id, { actor: 'alice', note: 'looks good' });
  assert.equal(approved.status, 'approved');
  assert.equal(approved.decidedBy, 'alice');

  // 2. Tampered args or toolName fail fingerprint check without consuming the ticket
  const tamperedArgs = queue.consume(t1.id, {
    toolName: 'prod_deploy',
    args: { ...argsReordered, extra: 'evil' },
  });
  assert.equal(tamperedArgs.ok, false);
  assert.match(tamperedArgs.reason, /fingerprint mismatch/i);
  assert.equal(queue.get(t1.id).status, 'approved');

  const tamperedTool = queue.consume(t1.id, {
    toolName: 'other_tool',
    args: argsReordered,
  });
  assert.equal(tamperedTool.ok, false);
  assert.match(tamperedTool.reason, /fingerprint mismatch/i);
  assert.equal(queue.get(t1.id).status, 'approved');

  // 3. Matching consume succeeds once even with reordered keys
  const firstConsume = queue.consume(t1.id, {
    toolName: 'prod_deploy',
    args: argsReordered,
  });
  assert.equal(firstConsume.ok, true);
  assert.equal(firstConsume.ticket.status, 'consumed');
  assert.ok(firstConsume.ticket.consumedAt);

  // 4. Second consume replay fails
  const secondConsume = queue.consume(t1.id, {
    toolName: 'prod_deploy',
    args: argsReordered,
  });
  assert.equal(secondConsume.ok, false);
  assert.match(secondConsume.reason, /already been consumed/i);
  assert.equal(queue.get(t1.id).status, 'consumed');

  // 5. Denied tickets cannot be approved or consumed
  const tDenied = queue.create({
    toolName: 'prod_deploy',
    args: { env: 'prod' },
    reason: 'Require approval',
  });
  const denied = queue.deny(tDenied.id, { actor: 'bob', note: 'wrong window' });
  assert.equal(denied.status, 'denied');
  assert.throws(
    () => queue.approve(tDenied.id, { actor: 'bob' }),
    (err) => err.statusCode === 409 && err.code === 'INVALID_STATE',
  );
  const consumeDenied = queue.consume(tDenied.id, {
    toolName: 'prod_deploy',
    args: { env: 'prod' },
  });
  assert.equal(consumeDenied.ok, false);
  assert.match(consumeDenied.reason, /denied/i);

  // 6. Expired pending and expired approved tickets cannot be approved or consumed
  const shortQueue = new ApprovalQueue({ ttlMs: 25 });
  const tExpPending = shortQueue.create({ toolName: 'prod_deploy', args: { step: 1 } });
  const tExpApproved = shortQueue.create({ toolName: 'prod_deploy', args: { step: 2 } });
  shortQueue.approve(tExpApproved.id, { actor: 'alice' });

  await sleep(50);

  assert.throws(
    () => shortQueue.approve(tExpPending.id, { actor: 'alice' }),
    (err) => err.statusCode === 409 && err.code === 'EXPIRED',
  );
  const expPendingConsume = shortQueue.consume(tExpPending.id, { toolName: 'prod_deploy', args: { step: 1 } });
  assert.equal(expPendingConsume.ok, false);
  assert.match(expPendingConsume.reason, /expired/i);
  assert.equal(shortQueue.get(tExpPending.id).status, 'expired');

  const expApprovedConsume = shortQueue.consume(tExpApproved.id, { toolName: 'prod_deploy', args: { step: 2 } });
  assert.equal(expApprovedConsume.ok, false);
  assert.match(expApprovedConsume.reason, /expired/i);
  assert.equal(shortQueue.get(tExpApproved.id).status, 'expired');
});

test('End-to-end HTTP Proxy + CLI approvals workflow enforces auth, strips _agentgateApprovalId, logs ledger, and blocks replay', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentgate-approval-e2e-'));
  const ledgerPath = path.join(tmpDir, 'approval.ledger.jsonl');
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const upstreamRequests = [];
  const upstreamServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    upstreamRequests.push(body);

    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        jsonrpc: '2.0',
        id: body.id,
        result: {
          deployed: true,
          tool: body.params?.name,
          receivedArgs: body.params?.arguments,
        },
      }),
    );
  });

  await new Promise((resolve) => upstreamServer.listen(0, '127.0.0.1', resolve));
  const upstreamPort = upstreamServer.address().port;

  const authToken = ['test', 'approval', 'bearer', '9988776655'].join('-');
  const tokenEnvVar = 'AGENTGATE_TEST_PROXY_TOKEN';
  const railwayToken = makeSyntheticRailwayToken();
  const ledger = new AuditLedger(ledgerPath);
  const policy = validatePolicy({
    tools: {
      requireApproval: ['prod_deploy'],
    },
  });

  const proxy = await startHttpProxy({
    host: '127.0.0.1',
    port: 0,
    upstreamUrl: `http://127.0.0.1:${upstreamPort}/mcp`,
    authToken,
    policy,
    ledger,
    enableApprovals: true,
  });

  t.after(async () => {
    await proxy.close();
    await new Promise((resolve) => upstreamServer.close(resolve));
  });

  // 1. First POST /mcp tools/call for prod_deploy returns -32005 with approvalId and does NOT call upstream
  const deployArgs = {
    environment: 'production',
    release: 'v0.2.0',
    RAILWAY_TOKEN: railwayToken,
  };
  const req1Res = await fetch(`${proxy.url}/mcp`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${authToken}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'prod_deploy',
        arguments: deployArgs,
      },
    }),
  });
  assert.equal(req1Res.status, 200);
  const req1Body = await req1Res.json();
  assert.equal(req1Body.error.code, -32005);
  const approvalId = req1Body.error?.data?.approvalId;
  assert.match(approvalId, /^apr_[0-9a-f]{16}$/);
  assert.equal(upstreamRequests.length, 0, 'Mock upstream must not be called before approval');

  // 2. Approval HTTP endpoints strictly enforce Bearer token auth (401 without or with wrong token)
  assert.equal((await fetch(`${proxy.url}/approvals`)).status, 401);
  assert.equal(
    (await fetch(`${proxy.url}/approvals`, { headers: { authorization: 'Bearer invalid' } })).status,
    401,
  );
  assert.equal(
    (await fetch(`${proxy.url}/approvals/${approvalId}/approve`, { method: 'POST', body: '{}' })).status,
    401,
  );
  assert.equal(
    (await fetch(`${proxy.url}/approvals/${approvalId}/deny`, { method: 'POST', body: '{}' })).status,
    401,
  );

  // 3. CLI `approvals list` with --auth-token-env works end-to-end
  const cliEnv = { ...process.env, [tokenEnvVar]: authToken };
  const listCli = await runCli(
    ['approvals', 'list', '--url', proxy.url, '--auth-token-env', tokenEnvVar, '--json'],
    { env: cliEnv },
  );
  assert.equal(listCli.code, 0, `CLI list failed: ${listCli.stderr}`);
  const listJson = JSON.parse(listCli.stdout);
  assert.equal(listJson.approvals.length, 1);
  assert.equal(listJson.approvals[0].id, approvalId);
  assert.equal(listJson.approvals[0].status, 'pending');
  assert.equal(listJson.approvals[0].redactedArgs.RAILWAY_TOKEN, '[REDACTED:railway_token]');
  assert.equal(listCli.stdout.includes(railwayToken), false);

  // 4. CLI `approvals approve` with --auth-token-env works end-to-end
  const approveCli = await runCli(
    [
      'approvals',
      'approve',
      approvalId,
      '--url',
      proxy.url,
      '--auth-token-env',
      tokenEnvVar,
      '--actor',
      'release-bot',
      '--note',
      'approved for v0.2.0',
    ],
    { env: cliEnv },
  );
  assert.equal(approveCli.code, 0, `CLI approve failed: ${approveCli.stderr}`);
  assert.match(approveCli.stdout, new RegExp(`Approval ${approvalId}: approved \\(prod_deploy\\)`));

  // 5. Re-submitting POST /mcp with _agentgateApprovalId strips it before forwarding and succeeds
  const execRes = await fetch(`${proxy.url}/mcp`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${authToken}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'prod_deploy',
        arguments: {
          RAILWAY_TOKEN: railwayToken,
          release: 'v0.2.0',
          environment: 'production',
          _agentgateApprovalId: approvalId,
        },
      },
    }),
  });
  assert.equal(execRes.status, 200);
  const execBody = await execRes.json();
  assert.equal(execBody.result.deployed, true);
  assert.equal(execBody.result.tool, 'prod_deploy');
  assert.equal(upstreamRequests.length, 1);

  const forwarded = upstreamRequests[0];
  assert.equal(Object.prototype.hasOwnProperty.call(forwarded.params, '_agentgateApprovalId'), false);
  assert.equal(
    Object.prototype.hasOwnProperty.call(forwarded.params.arguments, '_agentgateApprovalId'),
    false,
    '_agentgateApprovalId must be stripped before forwarding to upstream',
  );
  assert.deepEqual(forwarded.params.arguments, deployArgs);

  // 6. Second replay with the same approvalId is blocked without calling upstream
  const replayRes = await fetch(`${proxy.url}/mcp`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${authToken}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'prod_deploy',
        _agentgateApprovalId: approvalId,
        arguments: deployArgs,
      },
    }),
  });
  assert.equal(replayRes.status, 200);
  const replayBody = await replayRes.json();
  assert.equal(replayBody.error.code, -32003);
  assert.match(replayBody.error.message, /already been consumed/i);
  assert.equal(upstreamRequests.length, 1, 'Replayed approval must not reach upstream');

  // 7. AuditLedger logged approval_requested, approval_granted, approval_consumed and passes verifyLedgerLines
  const ledgerContent = fs.readFileSync(ledgerPath, 'utf8');
  const lines = ledgerContent.trim().split('\n');
  const verification = verifyLedgerLines(lines);
  assert.equal(verification.ok, true, `Ledger verification failed: ${verification.errors.join('; ')}`);

  const events = lines.map((l) => JSON.parse(l).event);
  assert.ok(events.includes('approval_requested'), 'Ledger missing approval_requested');
  assert.ok(events.includes('approval_granted'), 'Ledger missing approval_granted');
  assert.ok(events.includes('approval_consumed'), 'Ledger missing approval_consumed');
  assert.ok(events.includes('approval_rejected'), 'Ledger missing approval_rejected');
  assert.equal(ledgerContent.includes(railwayToken), false, 'Ledger must redact RAILWAY_TOKEN');
});
