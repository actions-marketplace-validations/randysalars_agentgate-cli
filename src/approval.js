/**
 * AgentGate human-in-the-loop risk-scored approval queue with cryptographic
 * tool+args fingerprinting, single-use anti-replay consumption, and secret redaction.
 * Pure Node.js ESM, zero external dependencies.
 */

import { createHash, randomBytes } from 'node:crypto';
import { canonicalize } from './lock.js';
import { isPlaceholderSecret, redactSecrets } from './rules.js';

const DEFAULT_TTL_MS = 300_000;
const DEFAULT_MAX_PENDING = 100;
const WEBHOOK_TIMEOUT_MS = 3_000;
const MAX_REDACT_DEPTH = 16;

const SENSITIVE_KEY_RE =
  /(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|AUTHORIZATION|AUTH|CREDENTIAL|PRIVATE_KEY|ACCESS_KEY|DATABASE_URL|DB_URL|CONNECTION_STRING)/i;

function sha256Hex(input) {
  return createHash('sha256').update(String(input), 'utf8').digest('hex');
}

function redactValue(value, depth = 0, seen = new WeakSet(), parentKey = '') {
  if (value === null || value === undefined) return value ?? null;
  if (typeof value === 'string') {
    if (parentKey && SENSITIVE_KEY_RE.test(parentKey) && !isPlaceholderSecret(value)) {
      return `[REDACTED:${parentKey.toLowerCase()}]`;
    }
    return redactSecrets(value);
  }
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'boolean') return value;
  if (depth >= MAX_REDACT_DEPTH) return '[TRUNCATED]';

  if (Array.isArray(value)) {
    if (seen.has(value)) return '[CIRCULAR]';
    seen.add(value);
    const out = value.map((item) => redactValue(item, depth + 1, seen, parentKey));
    seen.delete(value);
    return out;
  }

  if (typeof value === 'object') {
    if (seen.has(value)) return '[CIRCULAR]';
    seen.add(value);
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined || typeof v === 'function' || typeof v === 'symbol') continue;
      out[k] = redactValue(v, depth + 1, seen, k);
    }
    seen.delete(value);
    return out;
  }

  return String(value);
}

function parseIpv6Groups(rawAddr) {
  const addr = rawAddr.split('%')[0].toLowerCase();
  const doubleColonParts = addr.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side) => {
    if (!side) return [];
    const tokens = side.split(':');
    const groups = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const ipv4 = tok.split('.');
        if (ipv4.length !== 4) return null;
        const octets = ipv4.map((n) => (/^\d{1,3}$/.test(n) ? Number(n) : -1));
        if (octets.some((o) => o < 0 || o > 255)) return null;
        groups.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        groups.push(Number.parseInt(tok, 16));
      }
    }
    return groups;
  };

  if (doubleColonParts.length === 2) {
    const left = parseSide(doubleColonParts[0]);
    const right = parseSide(doubleColonParts[1]);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    return [...left, ...new Array(missing).fill(0), ...right];
  }

  const groups = parseSide(addr);
  if (!groups || groups.length !== 8) return null;
  return groups;
}

function isBlockedHttpsHost(hostname) {
  const normalized = hostname.toLowerCase().replace(/\.+$/, '');
  if (!normalized) return true;

  if (normalized === '127.0.0.1' || normalized === 'localhost') {
    return false;
  }

  if (
    normalized === 'metadata.google.internal' ||
    normalized === 'internal' ||
    normalized.endsWith('.internal') ||
    normalized === 'local' ||
    normalized.endsWith('.local')
  ) {
    return true;
  }

  const ipv4Match = normalized.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const a = Number(ipv4Match[1]);
    const b = Number(ipv4Match[2]);
    const c = Number(ipv4Match[3]);
    const d = Number(ipv4Match[4]);
    if (a > 255 || b > 255 || c > 255 || d > 255) return true;
    if (a === 0) return true;
    if (a === 10) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    return false;
  }

  if (normalized.startsWith('[') && normalized.endsWith(']')) {
    const groups = parseIpv6Groups(normalized.slice(1, -1));
    if (!groups) return true;
    // :: unspecified
    if (groups.every((g) => g === 0)) return true;
    // ::1 loopback
    if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true;
    // fc00::/7 ULA
    if ((groups[0] & 0xfe00) === 0xfc00) return true;
    // fe80::/10 link-local
    if ((groups[0] & 0xffc0) === 0xfe80) return true;
    // ff00::/8 multicast
    if ((groups[0] & 0xff00) === 0xff00) return true;
    // 64:ff9b::/96 NAT64 well-known prefix
    if (
      groups[0] === 0x0064 &&
      groups[1] === 0xff9b &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0
    ) {
      return true;
    }
    // ::ffff:0:0/96 IPv4-mapped IPv6
    if (
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0xffff
    ) {
      return true;
    }
  }

  return false;
}

export function validateWebhookUrl(webhookUrl) {
  if (webhookUrl === null || webhookUrl === undefined) return null;
  if (typeof webhookUrl !== 'string' || webhookUrl.trim().length === 0) {
    throw new Error('Invalid webhookUrl: expected non-empty URL string');
  }
  let parsed;
  try {
    parsed = new URL(webhookUrl);
  } catch (err) {
    throw new Error(`Invalid webhookUrl: ${err.message}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Invalid webhookUrl: embedded credentials in URL are not allowed');
  }
  const normalizedHost = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (parsed.protocol === 'https:') {
    if (isBlockedHttpsHost(normalizedHost)) {
      throw new Error(
        `Invalid webhookUrl: host "${parsed.hostname}" is a blocked private, link-local, or internal host`,
      );
    }
    return parsed.toString();
  }
  if (
    parsed.protocol === 'http:' &&
    (normalizedHost === '127.0.0.1' || normalizedHost === 'localhost')
  ) {
    return parsed.toString();
  }
  throw new Error(
    'Invalid webhookUrl: must use https:// (or http://127.0.0.1 / http://localhost for local testing)',
  );
}

function cloneTicket(ticket) {
  return structuredClone(ticket);
}

function createQueueError(message, statusCode, code) {
  const err = new Error(message);
  err.statusCode = statusCode;
  err.code = code;
  return err;
}

/**
 * Computes a deterministic SHA-256 fingerprint binding tool name and arguments.
 * @param {string} toolName
 * @param {any} args
 * @returns {string}
 */
export function computeApprovalFingerprint(toolName, args) {
  const normalizedTool = typeof toolName === 'string' ? toolName : String(toolName ?? '');
  const normalizedArgs = args ?? {};
  return sha256Hex(
    canonicalize({
      toolName: normalizedTool,
      args: normalizedArgs,
    }),
  );
}

/**
 * In-memory human-in-the-loop approval ticket queue with TTL, anti-replay,
 * cryptographic argument binding, secret redaction, and optional webhook alerts.
 */
export class ApprovalQueue {
  /**
   * @param {{ ttlMs?: number, maxPending?: number, webhookUrl?: string|null, webhookToken?: string|null, fetchImpl?: Function }} [options={}]
   */
  constructor({
    ttlMs = DEFAULT_TTL_MS,
    maxPending = DEFAULT_MAX_PENDING,
    webhookUrl = null,
    webhookToken = null,
    fetchImpl = globalThis.fetch,
  } = {}) {
    if (typeof ttlMs !== 'number' || !Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new Error('Invalid ApprovalQueue ttlMs: expected positive finite number');
    }
    if (!Number.isInteger(maxPending) || maxPending <= 0) {
      throw new Error('Invalid ApprovalQueue maxPending: expected positive integer');
    }

    this.ttlMs = ttlMs;
    this.maxPending = maxPending;
    this.webhookUrl = validateWebhookUrl(webhookUrl);
    this.webhookToken =
      typeof webhookToken === 'string' && webhookToken.trim().length > 0
        ? webhookToken.trim()
        : null;
    this.fetchImpl = typeof fetchImpl === 'function' ? fetchImpl : null;
    this.tickets = new Map();
  }

  /**
   * Computes a canonical SHA-256 fingerprint for `(toolName, args)`.
   * @param {string} toolName
   * @param {any} args
   * @returns {string}
   */
  fingerprint(toolName, args) {
    return computeApprovalFingerprint(toolName, args);
  }

  _refreshTicketExpiration(ticket, now = Date.now()) {
    if (!ticket) return ticket;
    const isExpirable =
      ticket.status === 'pending' || (ticket.status === 'approved' && ticket.consumedAt === null);
    if (isExpirable && now >= Date.parse(ticket.expiresAt)) {
      ticket.status = 'expired';
    }
    return ticket;
  }

  _pruneExpired(now = Date.now()) {
    let pendingCount = 0;
    for (const ticket of this.tickets.values()) {
      this._refreshTicketExpiration(ticket, now);
      if (ticket.status === 'pending') {
        pendingCount += 1;
      }
    }
    return pendingCount;
  }

  _evictOldestIfOversized() {
    const maxRetained = Math.max(this.maxPending * 4, 200);
    if (this.tickets.size < maxRetained) return;

    for (const [id, ticket] of this.tickets.entries()) {
      if (this.tickets.size < maxRetained) break;
      if (ticket.status === 'expired') {
        this.tickets.delete(id);
      }
    }

    for (const [id, ticket] of this.tickets.entries()) {
      if (this.tickets.size < maxRetained) break;
      if (ticket.status === 'consumed' || ticket.status === 'denied') {
        this.tickets.delete(id);
      }
    }
  }

  _dispatchWebhook(ticket) {
    if (!this.webhookUrl || !this.fetchImpl) return;

    const payload = {
      id: ticket.id,
      toolName: ticket.toolName,
      args: ticket.redactedArgs,
      redactedArgs: ticket.redactedArgs,
      matchedRules: ticket.matchedRules,
      reason: ticket.reason,
      expiresAt: ticket.expiresAt,
      status: ticket.status,
    };

    const headers = { 'content-type': 'application/json' };
    if (this.webhookToken) {
      headers.authorization = `Bearer ${this.webhookToken}`;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), WEBHOOK_TIMEOUT_MS);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }

    Promise.resolve()
      .then(() =>
        this.fetchImpl(this.webhookUrl, {
          method: 'POST',
          headers,
          body: JSON.stringify(payload),
          redirect: 'error',
          signal: controller.signal,
        }),
      )
      .catch(() => {
        // Non-blocking best-effort webhook dispatch; ignore network failures.
      })
      .finally(() => {
        clearTimeout(timer);
      });
  }

  /**
   * Creates a new pending approval ticket bound to `(toolName, args)`.
   * @param {{ toolName: string, args?: any, reason?: string, matchedRules?: Array }} params
   * @returns {object}
   */
  create({ toolName, args = {}, reason = '', matchedRules = [] } = {}) {
    const now = Date.now();
    const pendingCount = this._pruneExpired(now);
    this._evictOldestIfOversized();

    if (pendingCount >= this.maxPending) {
      throw createQueueError(
        `Approval queue full: maxPending (${this.maxPending}) reached`,
        429,
        'QUEUE_FULL',
      );
    }

    const normalizedTool = typeof toolName === 'string' ? toolName : String(toolName ?? '');
    const ticket = {
      id: `apr_${randomBytes(8).toString('hex')}`,
      status: 'pending',
      toolName: normalizedTool,
      fingerprint: this.fingerprint(normalizedTool, args),
      redactedArgs: redactValue(args ?? {}),
      reason: redactSecrets(String(reason ?? '')),
      matchedRules: Array.isArray(matchedRules)
        ? matchedRules.map((rule) =>
            rule && typeof rule === 'object' ? redactValue(rule) : redactSecrets(String(rule)),
          )
        : [],
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + this.ttlMs).toISOString(),
      decidedAt: null,
      decidedBy: null,
      decisionNote: null,
      consumedAt: null,
    };

    this.tickets.set(ticket.id, ticket);
    this._dispatchWebhook(ticket);
    return cloneTicket(ticket);
  }

  /**
   * Retrieves a ticket by id, updating its status to `'expired'` if past `expiresAt`.
   * @param {string} id
   * @returns {object|null}
   */
  get(id) {
    if (typeof id !== 'string' || id.length === 0) return null;
    const ticket = this.tickets.get(id);
    if (!ticket) return null;
    this._refreshTicketExpiration(ticket, Date.now());
    return cloneTicket(ticket);
  }

  /**
   * Lists tickets newest-first after updating expired states, optionally filtered by status.
   * @param {{ status?: string }} [options={}]
   * @returns {Array<object>}
   */
  list({ status } = {}) {
    const now = Date.now();
    this._pruneExpired(now);

    const all = Array.from(this.tickets.values()).reverse();
    const filtered =
      typeof status === 'string' && status.length > 0
        ? all.filter((ticket) => ticket.status === status)
        : all;
    return filtered.map(cloneTicket);
  }

  _decide(id, targetStatus, { actor = 'operator', note = '' } = {}) {
    const ticket = typeof id === 'string' ? this.tickets.get(id) : null;
    if (!ticket) {
      throw createQueueError(`Approval ticket not found: ${id}`, 404, 'NOT_FOUND');
    }

    const now = Date.now();
    this._refreshTicketExpiration(ticket, now);

    if (ticket.status === 'expired') {
      throw createQueueError(`Approval ticket "${id}" has expired`, 409, 'EXPIRED');
    }
    if (ticket.status !== 'pending') {
      throw createQueueError(
        `Approval ticket "${id}" cannot be decided in status "${ticket.status}"`,
        409,
        'INVALID_STATE',
      );
    }

    const cleanActor =
      typeof actor === 'string' && actor.trim().length > 0
        ? redactSecrets(actor.trim())
        : 'operator';
    const cleanNote = note !== null && note !== undefined ? redactSecrets(String(note)) : '';

    ticket.status = targetStatus;
    ticket.decidedAt = new Date(now).toISOString();
    ticket.decidedBy = cleanActor;
    ticket.decisionNote = cleanNote;

    return cloneTicket(ticket);
  }

  /**
   * Approves a pending, unexpired ticket.
   * @param {string} id
   * @param {{ actor?: string, note?: string }} [options={}]
   * @returns {object}
   */
  approve(id, options = {}) {
    return this._decide(id, 'approved', options);
  }

  /**
   * Denies a pending, unexpired ticket.
   * @param {string} id
   * @param {{ actor?: string, note?: string }} [options={}]
   * @returns {object}
   */
  deny(id, options = {}) {
    return this._decide(id, 'denied', options);
  }

  /**
   * Atomically verifies and consumes an approved ticket once for an exact `(toolName, args)` match.
   * @param {string} id
   * @param {{ toolName: string, args?: any }} params
   * @returns {{ ok: true, ticket: object } | { ok: false, reason: string }}
   */
  consume(id, { toolName, args = {} } = {}) {
    if (typeof id !== 'string' || id.trim().length === 0) {
      return { ok: false, reason: 'Missing approval ticket id' };
    }

    const ticket = this.tickets.get(id);
    if (!ticket) {
      return { ok: false, reason: `Approval ticket not found: ${id}` };
    }

    const now = Date.now();
    this._refreshTicketExpiration(ticket, now);

    if (ticket.status === 'expired') {
      return { ok: false, reason: `Approval ticket ${id} has expired` };
    }
    if (ticket.status === 'consumed' || ticket.consumedAt !== null) {
      return { ok: false, reason: `Approval ticket ${id} has already been consumed` };
    }
    if (ticket.status === 'denied') {
      return { ok: false, reason: `Approval ticket ${id} was denied` };
    }
    if (ticket.status !== 'approved') {
      return { ok: false, reason: `Approval ticket ${id} is ${ticket.status}, not approved` };
    }

    const expectedFingerprint = this.fingerprint(toolName, args);
    if (ticket.fingerprint !== expectedFingerprint) {
      return {
        ok: false,
        reason: `Approval ticket ${id} fingerprint mismatch for tool or arguments`,
      };
    }

    ticket.status = 'consumed';
    ticket.consumedAt = new Date(now).toISOString();

    return {
      ok: true,
      ticket: cloneTicket(ticket),
    };
  }
}

/**
 * Synchronous-protocol HTTP client for a remote agentgate-relay service.
 * Sends redacted args + canonical raw-args SHA-256 fingerprint so secrets never leave
 * the local proxy boundary while preserving exact single-use parameter binding.
 */
export class RelayApprovalClient {
  /**
   * @param {{ relayUrl: string, relayToken: string, timeoutMs?: number, fetchImpl?: Function }} options
   */
  constructor({ relayUrl, relayToken, timeoutMs = 5_000, fetchImpl = globalThis.fetch } = {}) {
    const validated = validateWebhookUrl(relayUrl);
    if (!validated) {
      throw new Error('Invalid relayUrl: expected non-empty URL string');
    }
    if (typeof relayToken !== 'string' || relayToken.trim().length === 0) {
      throw new Error('Invalid relayToken: expected non-empty Bearer token');
    }
    if (typeof fetchImpl !== 'function') {
      throw new Error('RelayApprovalClient requires a fetch implementation');
    }
    const parsed = new URL(validated);
    parsed.pathname = parsed.pathname.replace(/\/v1\/approvals\/?$/, '').replace(/\/+$/, '') || '/';
    parsed.search = '';
    parsed.hash = '';

    this.baseUrl = parsed.toString().replace(/\/+$/, '');
    this.relayToken = relayToken.trim();
    this.timeoutMs = Math.max(500, Number(timeoutMs) || 5_000);
    this.fetchImpl = fetchImpl;
  }

  async _request(method, routePath, bodyObj = undefined) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }

    try {
      const headers = {
        accept: 'application/json',
        authorization: `Bearer ${this.relayToken}`,
      };
      const init = {
        method,
        headers,
        redirect: 'error',
        signal: controller.signal,
      };
      if (bodyObj !== undefined) {
        headers['content-type'] = 'application/json';
        init.body = JSON.stringify(bodyObj);
      }

      const res = await this.fetchImpl(`${this.baseUrl}${routePath}`, init);
      const data = await res.json().catch(() => null);
      return { ok: res.ok, status: res.status, data };
    } finally {
      clearTimeout(timer);
    }
  }

  async create({ toolName, args = {}, reason = '', matchedRules = [] } = {}) {
    const normalizedTool = typeof toolName === 'string' ? toolName.trim() : String(toolName ?? '');
    const fingerprint = computeApprovalFingerprint(normalizedTool, args ?? {});
    const redactedArgs = redactValue(args ?? {});
    const safeReason = redactSecrets(String(reason ?? ''));
    const safeRules = Array.isArray(matchedRules)
      ? matchedRules.map((rule) =>
          rule && typeof rule === 'object' ? redactValue(rule) : redactSecrets(String(rule)),
        )
      : [];

    const res = await this._request('POST', '/v1/approvals', {
      toolName: normalizedTool,
      args: redactedArgs,
      fingerprint,
      reason: safeReason,
      matchedRules: safeRules,
    });
    if (!res.ok || !res.data?.ticket) {
      throw createQueueError(
        res.data?.error || `Relay ticket creation failed (HTTP ${res.status})`,
        res.status || 502,
        'RELAY_ERROR',
      );
    }
    return res.data.ticket;
  }

  async consume(id, { toolName, args = {} } = {}) {
    if (typeof id !== 'string' || id.trim().length === 0) {
      return { ok: false, reason: 'Missing approval ticket id' };
    }
    const normalizedTool = typeof toolName === 'string' ? toolName.trim() : String(toolName ?? '');
    const fingerprint = computeApprovalFingerprint(normalizedTool, args ?? {});

    try {
      const res = await this._request('POST', `/v1/approvals/${encodeURIComponent(id.trim())}/consume`, {
        toolName: normalizedTool,
        fingerprint,
      });
      if (!res.ok || !res.data?.ok) {
        return {
          ok: false,
          reason: res.data?.error || `Relay consume rejected (HTTP ${res.status})`,
        };
      }
      return { ok: true, ticket: res.data.ticket };
    } catch (err) {
      return {
        ok: false,
        reason: err?.name === 'AbortError' ? 'Approval relay timed out' : 'Approval relay unreachable',
      };
    }
  }

  async list({ status } = {}) {
    const qs = typeof status === 'string' && status.length > 0 ? `?status=${encodeURIComponent(status)}` : '';
    const res = await this._request('GET', `/v1/approvals${qs}`);
    if (!res.ok) {
      throw createQueueError(res.data?.error || `Relay list failed (HTTP ${res.status})`, res.status || 502, 'RELAY_ERROR');
    }
    return Array.isArray(res.data?.approvals) ? res.data.approvals : [];
  }

  async approve(id, { actor = 'operator', note = '' } = {}) {
    const res = await this._request('POST', `/v1/approvals/${encodeURIComponent(id)}/approve`, {
      actor: redactSecrets(String(actor || 'operator')),
      note: redactSecrets(String(note || '')),
    });
    if (!res.ok || !res.data?.ticket) {
      throw createQueueError(res.data?.error || `Relay approve failed (HTTP ${res.status})`, res.status || 502, 'RELAY_ERROR');
    }
    return res.data.ticket;
  }

  async deny(id, { actor = 'operator', note = '' } = {}) {
    const res = await this._request('POST', `/v1/approvals/${encodeURIComponent(id)}/deny`, {
      actor: redactSecrets(String(actor || 'operator')),
      note: redactSecrets(String(note || '')),
    });
    if (!res.ok || !res.data?.ticket) {
      throw createQueueError(res.data?.error || `Relay deny failed (HTTP ${res.status})`, res.status || 502, 'RELAY_ERROR');
    }
    return res.data.ticket;
  }
}
