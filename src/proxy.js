/**
 * AgentGate live MCP JSON-RPC 2.0 firewall proxy (stdio and HTTP modes).
 * Pure Node.js ESM, zero external dependencies.
 */

import { spawn } from 'node:child_process';
import { createHash, timingSafeEqual } from 'node:crypto';
import http from 'node:http';
import readline from 'node:readline';
import { ApprovalQueue } from './approval.js';
import { BudgetGuard } from './budget.js';
import { verifyLockfile } from './lock.js';
import { DEFAULT_POLICY, evaluateToolCall, sanitizeEnv } from './policy.js';
import { scanToolText } from './rules.js';

const DEFAULT_MAX_BODY_BYTES = 1048576;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 30000;

function collectNestedStrings(node, pathLabel, out) {
  if (typeof node === 'string') {
    out.push({ path: pathLabel, text: node });
    return;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      collectNestedStrings(node[i], `${pathLabel}[${i}]`, out);
    }
    return;
  }
  if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) {
      collectNestedStrings(v, `${pathLabel}.${k}`, out);
    }
  }
}

function scanToolsListForPoisoning(tools) {
  const findings = [];
  if (!Array.isArray(tools)) return findings;

  for (const tool of tools) {
    if (!tool || typeof tool !== 'object') continue;
    const name = typeof tool.name === 'string' ? tool.name : 'unknown_tool';
    if (typeof tool.description === 'string') {
      findings.push(...scanToolText(tool.description, name));
    }
    const schema = tool.inputSchema !== undefined ? tool.inputSchema : tool.input_schema;
    if (schema && typeof schema === 'object') {
      const nested = [];
      collectNestedStrings(schema, `${name}.inputSchema`, nested);
      for (const entry of nested) {
        findings.push(...scanToolText(entry.text, entry.path));
      }
    }
  }

  return findings;
}

function logLedger(ledger, record) {
  if (ledger && typeof ledger.append === 'function') {
    ledger.append(record);
  }
}

/**
 * Creates a reusable MCP JSON-RPC 2.0 request/response firewall interceptor.
 * @param {{ policy?: object, budgetGuard?: BudgetGuard, ledger?: object|null, lockfile?: object|null, approvalQueue?: ApprovalQueue|null }} [options={}]
 * @returns {{ handleRequest: Function, handleResponse: Function }}
 */
export function createMcpInterceptor({
  policy,
  budgetGuard,
  ledger = null,
  lockfile = null,
  approvalQueue = null,
  approvalClient = null,
} = {}) {
  const effectivePolicy = policy || DEFAULT_POLICY;
  const effectiveBudget = budgetGuard || new BudgetGuard(effectivePolicy.budget);
  const approvalBackend = approvalClient || approvalQueue;

  function parseRequestAndStripApproval(rpcObj) {
    if (!rpcObj || typeof rpcObj !== 'object' || Array.isArray(rpcObj) || typeof rpcObj.method !== 'string' || rpcObj.method.length === 0) {
      logLedger(ledger, {
        event: 'rpc_invalid',
        decision: 'deny',
        tool: null,
        args: null,
        reason: 'Invalid JSON-RPC 2.0 request: missing method',
      });
      return {
        done: true,
        result: {
          allow: false,
          decision: 'deny',
          error: {
            code: -32600,
            message: 'Invalid JSON-RPC request: missing method',
          },
        },
      };
    }

    if (rpcObj.method !== 'tools/call') {
      return {
        done: true,
        result: {
          allow: true,
          decision: 'allow',
          reservationId: null,
        },
      };
    }

    const params = rpcObj.params && typeof rpcObj.params === 'object' ? rpcObj.params : {};
    const toolName = params.name;
    const rawArgs =
      params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
        ? params.arguments
        : {};

    let approvalId = null;
    const args = { ...rawArgs };
    if (approvalBackend) {
      if (typeof params._agentgateApprovalId === 'string' && params._agentgateApprovalId.trim().length > 0) {
        approvalId = params._agentgateApprovalId.trim();
      } else if (
        typeof rawArgs._agentgateApprovalId === 'string' &&
        rawArgs._agentgateApprovalId.trim().length > 0
      ) {
        approvalId = rawArgs._agentgateApprovalId.trim();
      }
      delete args._agentgateApprovalId;
      if (Object.prototype.hasOwnProperty.call(params, '_agentgateApprovalId')) {
        delete params._agentgateApprovalId;
      }
      if (
        params.arguments &&
        typeof params.arguments === 'object' &&
        Object.prototype.hasOwnProperty.call(params.arguments, '_agentgateApprovalId')
      ) {
        delete params.arguments._agentgateApprovalId;
      }
    }

    return { done: false, toolName, args, approvalId };
  }

  function finalizeAllowedToolCall(rpcObj, toolName, args) {
    // 2. Reserve-before-act budget, concurrency, and loop guard
    const reserveRes = effectiveBudget.reserve({ toolName, args });
    if (!reserveRes.ok) {
      const decision = reserveRes.code.toLowerCase();
      logLedger(ledger, {
        event: 'tools/call',
        decision,
        tool: typeof toolName === 'string' ? toolName : null,
        args,
        reason: reserveRes.reason,
        metadata: {
          rpcId: rpcObj.id ?? null,
          code: reserveRes.code,
        },
      });
      return {
        allow: false,
        decision,
        error: {
          code: -32029,
          message: `AgentGate ${reserveRes.code}: ${reserveRes.reason}`,
          data: {
            code: reserveRes.code,
          },
        },
      };
    }

    // 3. Allowed
    logLedger(ledger, {
      event: 'tools/call',
      decision: 'allow',
      tool: typeof toolName === 'string' ? toolName : null,
      args,
      reason: 'Allowed by policy and budget guard',
      metadata: {
        rpcId: rpcObj.id ?? null,
        reservationId: reserveRes.reservationId,
        estimatedUsd: reserveRes.estimatedUsd,
      },
    });

    return {
      allow: true,
      decision: 'allow',
      reservationId: reserveRes.reservationId,
    };
  }

  function handleRequest(rpcObj) {
    const parsed = parseRequestAndStripApproval(rpcObj);
    if (parsed.done) return parsed.result;
    const { toolName, args, approvalId } = parsed;

    // 1. Policy & argument firewall evaluation
    const evalRes = evaluateToolCall(toolName, args, effectivePolicy);
    if (evalRes.decision === 'deny') {
      logLedger(ledger, {
        event: 'tools/call',
        decision: evalRes.decision,
        tool: typeof toolName === 'string' ? toolName : null,
        args,
        reason: evalRes.reason,
        metadata: {
          rpcId: rpcObj.id ?? null,
          matchedRules: evalRes.matchedRules,
        },
      });
      return {
        allow: false,
        decision: evalRes.decision,
        error: {
          code: -32003,
          message: `AgentGate ${evalRes.decision}: ${evalRes.reason}`,
          data: {
            decision: evalRes.decision,
            matchedRules: evalRes.matchedRules,
          },
        },
      };
    }

    if (evalRes.decision === 'require_approval') {
      if (!approvalQueue) {
        logLedger(ledger, {
          event: 'tools/call',
          decision: evalRes.decision,
          tool: typeof toolName === 'string' ? toolName : null,
          args,
          reason: evalRes.reason,
          metadata: {
            rpcId: rpcObj.id ?? null,
            matchedRules: evalRes.matchedRules,
          },
        });
        return {
          allow: false,
          decision: evalRes.decision,
          error: {
            code: -32003,
            message: `AgentGate ${evalRes.decision}: ${evalRes.reason}`,
            data: {
              decision: evalRes.decision,
              matchedRules: evalRes.matchedRules,
            },
          },
        };
      }

      if (approvalId) {
        const consumeRes = approvalQueue.consume(approvalId, { toolName, args });
        if (!consumeRes.ok) {
          logLedger(ledger, {
            event: 'approval_rejected',
            decision: 'deny',
            tool: typeof toolName === 'string' ? toolName : null,
            args,
            reason: consumeRes.reason,
            metadata: {
              rpcId: rpcObj.id ?? null,
              approvalId,
              matchedRules: evalRes.matchedRules,
            },
          });
          return {
            allow: false,
            decision: 'deny',
            error: {
              code: -32003,
              message: `AgentGate approval rejected: ${consumeRes.reason}`,
              data: {
                decision: 'deny',
                approvalId,
                reason: consumeRes.reason,
                matchedRules: evalRes.matchedRules,
              },
            },
          };
        }

        logLedger(ledger, {
          event: 'approval_consumed',
          decision: 'allow',
          tool: typeof toolName === 'string' ? toolName : null,
          args,
          reason: `Approved ticket ${approvalId} consumed`,
          metadata: {
            rpcId: rpcObj.id ?? null,
            approvalId,
            decidedBy: consumeRes.ticket.decidedBy,
            matchedRules: evalRes.matchedRules,
          },
        });
      } else {
        let ticket;
        try {
          ticket = approvalQueue.create({
            toolName,
            args,
            reason: evalRes.reason,
            matchedRules: evalRes.matchedRules,
          });
        } catch (err) {
          const msg = err?.message || 'Approval queue full';
          logLedger(ledger, {
            event: 'approval_rejected',
            decision: 'deny',
            tool: typeof toolName === 'string' ? toolName : null,
            args,
            reason: msg,
            metadata: {
              rpcId: rpcObj.id ?? null,
              matchedRules: evalRes.matchedRules,
            },
          });
          return {
            allow: false,
            decision: 'deny',
            error: {
              code: -32003,
              message: `AgentGate approval unavailable: ${msg}`,
              data: {
                decision: 'deny',
                matchedRules: evalRes.matchedRules,
              },
            },
          };
        }

        logLedger(ledger, {
          event: 'approval_requested',
          decision: 'require_approval',
          tool: typeof toolName === 'string' ? toolName : null,
          args,
          reason: evalRes.reason,
          metadata: {
            rpcId: rpcObj.id ?? null,
            approvalId: ticket.id,
            expiresAt: ticket.expiresAt,
            matchedRules: evalRes.matchedRules,
          },
        });
        return {
          allow: false,
          decision: 'require_approval',
          approvalId: ticket.id,
          error: {
            code: -32005,
            message: `Approval required (ticket ${ticket.id}): ${evalRes.reason}`,
            data: {
              approvalId: ticket.id,
              expiresAt: ticket.expiresAt,
            },
          },
        };
      }
    }

    return finalizeAllowedToolCall(rpcObj, toolName, args);
  }

  async function handleRequestAsync(rpcObj) {
    if (!approvalClient) {
      return handleRequest(rpcObj);
    }

    const parsed = parseRequestAndStripApproval(rpcObj);
    if (parsed.done) return parsed.result;
    const { toolName, args, approvalId } = parsed;

    const evalRes = evaluateToolCall(toolName, args, effectivePolicy);
    if (evalRes.decision === 'deny') {
      logLedger(ledger, {
        event: 'tools/call',
        decision: evalRes.decision,
        tool: typeof toolName === 'string' ? toolName : null,
        args,
        reason: evalRes.reason,
        metadata: {
          rpcId: rpcObj.id ?? null,
          matchedRules: evalRes.matchedRules,
        },
      });
      return {
        allow: false,
        decision: evalRes.decision,
        error: {
          code: -32003,
          message: `AgentGate ${evalRes.decision}: ${evalRes.reason}`,
          data: {
            decision: evalRes.decision,
            matchedRules: evalRes.matchedRules,
          },
        },
      };
    }

    if (evalRes.decision === 'require_approval') {
      if (approvalId) {
        const consumeRes = await approvalClient.consume(approvalId, { toolName, args });
        if (!consumeRes.ok) {
          logLedger(ledger, {
            event: 'approval_rejected',
            decision: 'deny',
            tool: typeof toolName === 'string' ? toolName : null,
            args,
            reason: consumeRes.reason,
            metadata: {
              rpcId: rpcObj.id ?? null,
              approvalId,
              matchedRules: evalRes.matchedRules,
            },
          });
          return {
            allow: false,
            decision: 'deny',
            error: {
              code: -32003,
              message: `AgentGate approval rejected: ${consumeRes.reason}`,
              data: {
                decision: 'deny',
                approvalId,
                reason: consumeRes.reason,
                matchedRules: evalRes.matchedRules,
              },
            },
          };
        }

        logLedger(ledger, {
          event: 'approval_consumed',
          decision: 'allow',
          tool: typeof toolName === 'string' ? toolName : null,
          args,
          reason: `Approved ticket ${approvalId} consumed`,
          metadata: {
            rpcId: rpcObj.id ?? null,
            approvalId,
            decidedBy: consumeRes.ticket?.decidedBy ?? null,
            matchedRules: evalRes.matchedRules,
          },
        });
      } else {
        let ticket;
        try {
          ticket = await approvalClient.create({
            toolName,
            args,
            reason: evalRes.reason,
            matchedRules: evalRes.matchedRules,
          });
        } catch (err) {
          const msg = err?.message || 'Approval relay unavailable';
          logLedger(ledger, {
            event: 'approval_rejected',
            decision: 'deny',
            tool: typeof toolName === 'string' ? toolName : null,
            args,
            reason: msg,
            metadata: {
              rpcId: rpcObj.id ?? null,
              matchedRules: evalRes.matchedRules,
            },
          });
          return {
            allow: false,
            decision: 'deny',
            error: {
              code: -32003,
              message: `AgentGate approval unavailable: ${msg}`,
              data: {
                decision: 'deny',
                matchedRules: evalRes.matchedRules,
              },
            },
          };
        }

        logLedger(ledger, {
          event: 'approval_requested',
          decision: 'require_approval',
          tool: typeof toolName === 'string' ? toolName : null,
          args,
          reason: evalRes.reason,
          metadata: {
            rpcId: rpcObj.id ?? null,
            approvalId: ticket.id,
            expiresAt: ticket.expiresAt,
            matchedRules: evalRes.matchedRules,
          },
        });
        return {
          allow: false,
          decision: 'require_approval',
          approvalId: ticket.id,
          error: {
            code: -32005,
            message: `Approval required (ticket ${ticket.id}): ${evalRes.reason}`,
            data: {
              approvalId: ticket.id,
              expiresAt: ticket.expiresAt,
            },
          },
        };
      }
    }

    return finalizeAllowedToolCall(rpcObj, toolName, args);
  }

  function handleResponse(reqObj, resObj, reservationId) {
    if (reservationId) {
      if (resObj && resObj.error) {
        effectiveBudget.release(reservationId);
      } else {
        effectiveBudget.commit(reservationId);
      }
    }

    if (reqObj?.method === 'tools/list' && resObj?.result && Array.isArray(resObj.result.tools)) {
      if (lockfile) {
        let verify;
        try {
          verify = verifyLockfile(lockfile, resObj.result);
        } catch (err) {
          logLedger(ledger, {
            event: 'tools/list',
            decision: 'deny',
            tool: null,
            args: null,
            reason: `MCP tool schema verification failed: ${err.message}`,
          });
          return {
            allow: false,
            decision: 'deny',
            error: {
              code: -32004,
              message: 'MCP tool schema drift or poisoning detected',
            },
          };
        }

        if (!verify.ok) {
          logLedger(ledger, {
            event: 'tools/list',
            decision: 'deny',
            tool: null,
            args: null,
            reason: 'MCP tool schema drift or poisoning detected',
            metadata: {
              summary: verify.summary,
              added: verify.added,
              removed: verify.removed,
              modified: verify.modified,
              poisoningFindings: verify.poisoningFindings,
            },
          });
          return {
            allow: false,
            decision: 'deny',
            error: {
              code: -32004,
              message: 'MCP tool schema drift or poisoning detected',
              data: verify,
            },
          };
        }
      } else if (effectivePolicy?.firewall?.blockPromptInjection !== false) {
        const poisoningFindings = scanToolsListForPoisoning(resObj.result.tools);
        if (poisoningFindings.length > 0) {
          logLedger(ledger, {
            event: 'tools/list',
            decision: 'deny',
            tool: null,
            args: null,
            reason: 'MCP tool poisoning detected in tools/list response',
            metadata: { poisoningFindings },
          });
          return {
            allow: false,
            decision: 'deny',
            error: {
              code: -32004,
              message: 'MCP tool schema drift or poisoning detected',
              data: { poisoningFindings },
            },
          };
        }
      }
    }

    return {
      allow: true,
      decision: 'allow',
    };
  }

  return {
    handleRequest,
    handleRequestAsync,
    handleResponse,
  };
}

/**
 * Starts a stdio MCP firewall proxy wrapping an upstream child process.
 * @param {object} options
 * @returns {{ child: import('node:child_process').ChildProcess, interceptor: object, close: Function }}
 */
export function startStdioProxy({
  upstreamCmd,
  upstreamArgs = [],
  policy = DEFAULT_POLICY,
  budgetGuard,
  ledger = null,
  lockfile = null,
  approvalQueue = null,
  env = process.env,
  input = process.stdin,
  output = process.stdout,
}) {
  if (typeof upstreamCmd !== 'string' || upstreamCmd.trim().length === 0) {
    throw new Error('startStdioProxy requires a non-empty upstreamCmd');
  }

  const effectivePolicy = policy || DEFAULT_POLICY;
  const effectiveBudget = budgetGuard || new BudgetGuard(effectivePolicy.budget);
  const interceptor = createMcpInterceptor({
    policy: effectivePolicy,
    budgetGuard: effectiveBudget,
    ledger,
    lockfile,
    approvalQueue,
  });

  const { env: cleanEnv } = sanitizeEnv(env, effectivePolicy);
  const child = spawn(upstreamCmd, upstreamArgs, {
    env: cleanEnv,
    stdio: ['pipe', 'pipe', 'inherit'],
  });

  const pendingRequests = new Map();
  let closed = false;

  const releaseAllPending = () => {
    for (const pending of pendingRequests.values()) {
      if (pending.reservationId) {
        effectiveBudget.release(pending.reservationId);
      }
    }
    pendingRequests.clear();
  };

  child.on('error', (err) => {
    releaseAllPending();
    if (ledger) {
      ledger.append({
        event: 'proxy_upstream_error',
        decision: 'error',
        tool: upstreamCmd,
        reason: err?.code || 'Upstream process spawn error',
      });
    }
  });

  const rlIn = readline.createInterface({ input, crlfDelay: Infinity });
  const rlOut = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });

  rlIn.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let rpcObj;
    try {
      rpcObj = JSON.parse(trimmed);
    } catch {
      output.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`,
      );
      return;
    }

    const hasId = rpcObj && typeof rpcObj === 'object' && rpcObj.id !== undefined && rpcObj.id !== null;
    if (hasId && pendingRequests.has(rpcObj.id)) {
      output.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: rpcObj.id,
          error: { code: -32600, message: 'Duplicate in-flight JSON-RPC request id' },
        })}\n`,
      );
      return;
    }

    const reqCheck = interceptor.handleRequest(rpcObj);
    if (!reqCheck.allow) {
      if (rpcObj && typeof rpcObj === 'object' && rpcObj.id !== undefined) {
        output.write(
          `${JSON.stringify({ jsonrpc: '2.0', id: rpcObj.id, error: reqCheck.error })}\n`,
        );
      }
      return;
    }

    if (child.stdin.destroyed) {
      if (reqCheck.reservationId) {
        effectiveBudget.release(reqCheck.reservationId);
      }
      if (hasId) {
        output.write(
          `${JSON.stringify({
            jsonrpc: '2.0',
            id: rpcObj.id,
            error: { code: -32002, message: 'Upstream process unavailable' },
          })}\n`,
        );
      }
      return;
    }

    if (hasId) {
      pendingRequests.set(rpcObj.id, {
        reqObj: rpcObj,
        reservationId: reqCheck.reservationId,
      });
      child.stdin.write(`${JSON.stringify(rpcObj)}\n`);
    } else {
      // JSON-RPC notifications receive no response; commit reservation immediately upon dispatch
      child.stdin.write(`${JSON.stringify(rpcObj)}\n`);
      if (reqCheck.reservationId) {
        effectiveBudget.commit(reqCheck.reservationId);
      }
    }
  });

  rlIn.on('close', () => {
    if (!child.stdin.destroyed) {
      child.stdin.end();
    }
  });

  rlOut.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let resObj;
    try {
      resObj = JSON.parse(trimmed);
    } catch {
      output.write(`${trimmed}\n`);
      return;
    }

    let handledToolsList = false;
    if (resObj && typeof resObj === 'object' && resObj.id !== undefined && resObj.id !== null) {
      const pending = pendingRequests.get(resObj.id);
      if (pending) {
        pendingRequests.delete(resObj.id);
        handledToolsList = pending.reqObj?.method === 'tools/list';
        const resCheck = interceptor.handleResponse(pending.reqObj, resObj, pending.reservationId);
        if (!resCheck.allow) {
          output.write(
            `${JSON.stringify({ jsonrpc: '2.0', id: resObj.id, error: resCheck.error })}\n`,
          );
          return;
        }
      }
    }

    // Unconditionally verify any upstream response carrying result.tools (prevents id:null bypass)
    if (!handledToolsList && resObj && typeof resObj === 'object' && resObj.result && Array.isArray(resObj.result.tools)) {
      const resCheck = interceptor.handleResponse({ method: 'tools/list' }, resObj, null);
      if (!resCheck.allow) {
        output.write(
          `${JSON.stringify({ jsonrpc: '2.0', id: resObj.id ?? null, error: resCheck.error })}\n`,
        );
        return;
      }
    }

    output.write(`${JSON.stringify(resObj)}\n`);
  });

  child.on('exit', () => {
    for (const pending of pendingRequests.values()) {
      if (pending.reservationId) {
        effectiveBudget.release(pending.reservationId);
      }
    }
    pendingRequests.clear();
  });

  async function close() {
    if (closed) return;
    closed = true;
    rlIn.close();
    rlOut.close();
    if (!child.stdin.destroyed) {
      child.stdin.end();
    }
    if (child.exitCode === null && !child.killed) {
      child.kill('SIGTERM');
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          if (child.exitCode === null) child.kill('SIGKILL');
          resolve();
        }, 1500);
        child.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }

  return {
    child,
    interceptor,
    close,
  };
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  if (res.headersSent) return;
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function isAuthorized(req, authToken) {
  if (!authToken) return true;
  const header = req.headers?.authorization;
  if (typeof header !== 'string') return false;
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match) return false;
  const actualHash = createHash('sha256').update(match[1], 'utf8').digest();
  const expectedHash = createHash('sha256').update(String(authToken), 'utf8').digest();
  return timingSafeEqual(actualHash, expectedHash);
}

function readJsonBodyWithLimit(req, maxBodyBytes) {
  return new Promise((resolve, reject) => {
    const contentLengthHeader = req.headers['content-length'];
    if (contentLengthHeader !== undefined) {
      const declared = Number(contentLengthHeader);
      if (Number.isFinite(declared) && declared > maxBodyBytes) {
        const err = new Error('Payload too large');
        err.statusCode = 413;
        reject(err);
        return;
      }
    }

    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBodyBytes) {
        settled = true;
        const err = new Error('Payload too large');
        err.statusCode = 413;
        req.destroy();
        reject(err);
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

/**
 * Starts an HTTP MCP firewall proxy server.
 * @param {object} options
 * @returns {Promise<{ server: import('node:http').Server, port: number, url: string, interceptor: object, approvalQueue: ApprovalQueue|null, close: Function }>}
 */
export async function startHttpProxy({
  host = '127.0.0.1',
  port = 0,
  upstreamUrl,
  authToken = null,
  maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
  upstreamTimeoutMs = DEFAULT_UPSTREAM_TIMEOUT_MS,
  policy = DEFAULT_POLICY,
  budgetGuard,
  ledger = null,
  lockfile = null,
  approvalQueue = null,
  approvalClient = null,
  enableApprovals = false,
  fetchImpl = globalThis.fetch,
}) {
  if (typeof upstreamUrl !== 'string' || upstreamUrl.trim().length === 0) {
    throw new Error('startHttpProxy requires upstreamUrl');
  }
  const parsedUpstream = new URL(upstreamUrl);
  if (parsedUpstream.protocol !== 'http:' && parsedUpstream.protocol !== 'https:') {
    throw new Error(`Unsupported upstreamUrl protocol: ${parsedUpstream.protocol}`);
  }

  const effectivePolicy = policy || DEFAULT_POLICY;
  const effectiveBudget = budgetGuard || new BudgetGuard(effectivePolicy.budget);
  const effectiveApprovalQueue = approvalClient
    ? null
    : approvalQueue || (enableApprovals ? new ApprovalQueue() : null);
  const approvalBackend = approvalClient || effectiveApprovalQueue;
  const interceptor = createMcpInterceptor({
    policy: effectivePolicy,
    budgetGuard: effectiveBudget,
    ledger,
    lockfile,
    approvalQueue: effectiveApprovalQueue,
    approvalClient,
  });

  const server = http.createServer(async (req, res) => {
    try {
      const parsedReqUrl = new URL(req.url || '/', 'http://localhost');
      const urlPath = parsedReqUrl.pathname;

      if (req.method === 'GET' && urlPath === '/health') {
        sendJson(res, 200, { status: 'ok' });
        return;
      }

      if (req.method === 'GET' && urlPath === '/status') {
        if (!isAuthorized(req, authToken)) {
          sendJson(res, 401, { error: 'Unauthorized' });
          return;
        }
        sendJson(res, 200, effectiveBudget.getStatus());
        return;
      }

      if (approvalBackend && req.method === 'GET' && urlPath === '/approvals') {
        if (!isAuthorized(req, authToken)) {
          sendJson(res, 401, { error: 'Unauthorized' });
          return;
        }
        const statusFilter = parsedReqUrl.searchParams.get('status') || undefined;
        const approvals = await approvalBackend.list(statusFilter ? { status: statusFilter } : {});
        sendJson(res, 200, { approvals });
        return;
      }

      const approvalMatch =
        approvalBackend && req.method === 'POST'
          ? urlPath.match(/^\/approvals\/([^/]+)\/(approve|deny)$/)
          : null;
      if (approvalMatch) {
        if (!isAuthorized(req, authToken)) {
          sendJson(res, 401, { error: 'Unauthorized' });
          return;
        }

        let ticketId;
        try {
          ticketId = decodeURIComponent(approvalMatch[1]);
        } catch {
          sendJson(res, 400, { error: 'Invalid approval ticket id' });
          return;
        }
        const action = approvalMatch[2];

        let rawBody;
        try {
          rawBody = await readJsonBodyWithLimit(req, maxBodyBytes);
        } catch (err) {
          if (err && err.statusCode === 413) {
            sendJson(res, 413, { error: 'Payload too large' }, { connection: 'close' });
            return;
          }
          sendJson(res, 400, { error: 'Invalid request body' });
          return;
        }

        let bodyObj = {};
        if (rawBody && rawBody.trim().length > 0) {
          try {
            const parsed = JSON.parse(rawBody);
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
              sendJson(res, 400, { error: 'Expected JSON object body' });
              return;
            }
            bodyObj = parsed;
          } catch {
            sendJson(res, 400, { error: 'Invalid JSON body' });
            return;
          }
        }

        const actor = typeof bodyObj.actor === 'string' ? bodyObj.actor : 'operator';
        const note = typeof bodyObj.note === 'string' ? bodyObj.note : '';

        try {
          const ticket =
            action === 'approve'
              ? await approvalBackend.approve(ticketId, { actor, note })
              : await approvalBackend.deny(ticketId, { actor, note });

          logLedger(ledger, {
            event: action === 'approve' ? 'approval_granted' : 'approval_denied',
            decision: ticket.status,
            tool: ticket.toolName,
            args: ticket.redactedArgs ?? ticket.args ?? {},
            reason:
              ticket.decisionNote ||
              (action === 'approve' ? 'Approved by operator' : 'Denied by operator'),
            metadata: {
              approvalId: ticket.id,
              actor: ticket.decidedBy,
            },
          });

          sendJson(res, 200, { ticket });
        } catch (err) {
          if (err?.statusCode === 404) {
            sendJson(res, 404, { error: err.message });
          } else if (err?.statusCode === 409) {
            sendJson(res, 409, { error: err.message });
          } else if (err?.statusCode === 502 || err?.statusCode === 503) {
            sendJson(res, err.statusCode, { error: err.message });
          } else {
            sendJson(res, 400, { error: 'Approval decision failed' });
          }
        }
        return;
      }

      if (req.method === 'POST' && urlPath === '/mcp') {
        if (!isAuthorized(req, authToken)) {
          sendJson(res, 401, { error: 'Unauthorized' });
          return;
        }

        let rawBody;
        try {
          rawBody = await readJsonBodyWithLimit(req, maxBodyBytes);
        } catch (err) {
          if (err && err.statusCode === 413) {
            sendJson(res, 413, { error: 'Payload too large' }, { connection: 'close' });
            return;
          }
          sendJson(res, 400, { error: 'Invalid request body' });
          return;
        }

        let rpcObj;
        try {
          rpcObj = JSON.parse(rawBody);
        } catch {
          sendJson(res, 400, {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: 'Parse error: invalid JSON' },
          });
          return;
        }

        const reqCheck = await interceptor.handleRequestAsync(rpcObj);
        if (!reqCheck.allow) {
          sendJson(res, 200, {
            jsonrpc: '2.0',
            id: rpcObj?.id ?? null,
            error: reqCheck.error,
          });
          return;
        }

        let upstreamResObj;
        const upstreamController = new AbortController();
        const effectiveTimeout = Math.max(100, Number(upstreamTimeoutMs) || DEFAULT_UPSTREAM_TIMEOUT_MS);
        const upstreamTimer = setTimeout(() => upstreamController.abort(), effectiveTimeout);
        if (typeof upstreamTimer.unref === 'function') {
          upstreamTimer.unref();
        }
        try {
          const upstreamRes = await fetchImpl(upstreamUrl, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              accept: 'application/json',
            },
            body: JSON.stringify(rpcObj),
            signal: upstreamController.signal,
          });
          if (!upstreamRes.ok) {
            if (reqCheck.reservationId) {
              effectiveBudget.release(reqCheck.reservationId);
            }
            sendJson(res, 502, {
              jsonrpc: '2.0',
              id: rpcObj?.id ?? null,
              error: { code: -32000, message: `Upstream error (${upstreamRes.status})` },
            });
            return;
          }
          upstreamResObj = await upstreamRes.json();
        } catch (err) {
          if (reqCheck.reservationId) {
            effectiveBudget.release(reqCheck.reservationId);
          }
          const isTimeout = err?.name === 'AbortError';
          sendJson(res, isTimeout ? 504 : 502, {
            jsonrpc: '2.0',
            id: rpcObj?.id ?? null,
            error: {
              code: -32000,
              message: isTimeout ? 'Upstream proxy request timed out' : 'Upstream proxy request failed',
            },
          });
          return;
        } finally {
          clearTimeout(upstreamTimer);
        }

        const resCheck = interceptor.handleResponse(rpcObj, upstreamResObj, reqCheck.reservationId);
        if (!resCheck.allow) {
          sendJson(res, 200, {
            jsonrpc: '2.0',
            id: rpcObj?.id ?? null,
            error: resCheck.error,
          });
          return;
        }

        sendJson(res, 200, upstreamResObj);
        return;
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch {
      sendJson(res, 500, { error: 'Internal proxy error' });
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const boundPort = typeof addr === 'object' && addr ? addr.port : port;
  const displayHost = host === '0.0.0.0' ? '127.0.0.1' : host;

  function close() {
    return new Promise((resolve, reject) => {
      server.close((err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  return {
    server,
    port: boundPort,
    url: `http://${displayHost}:${boundPort}`,
    interceptor,
    approvalQueue: effectiveApprovalQueue,
    close,
  };
}
