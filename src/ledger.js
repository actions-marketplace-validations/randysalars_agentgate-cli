/**
 * AgentGate tamper-evident SHA-256 hash-chained JSONL audit ledger and verifier.
 * Pure Node.js ESM, zero external dependencies.
 */

import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canonicalize } from './lock.js';
import { isPlaceholderSecret, redactSecrets } from './rules.js';

const MAX_REDACT_DEPTH = 16;
const SENSITIVE_KEY_RE =
  /(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|AUTHORIZATION|AUTH|CREDENTIAL|PRIVATE_KEY|ACCESS_KEY|DATABASE_URL|DB_URL|CONNECTION_STRING)/i;

function assertNotSymlink(filePath) {
  if (fs.existsSync(filePath)) {
    const stat = fs.lstatSync(filePath);
    if (stat.isSymbolicLink()) {
      throw new Error(`Refusing to access symlinked ledger path: ${filePath}`);
    }
  }
}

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

function computeEntryHash(payload) {
  return sha256Hex(
    canonicalize({
      seq: payload.seq,
      ts: payload.ts,
      event: payload.event,
      decision: payload.decision,
      tool: payload.tool,
      redactedArgs: payload.redactedArgs,
      reason: payload.reason,
      metadata: payload.metadata,
      prevHash: payload.prevHash,
    }),
  );
}

/**
 * Append-only SHA-256 hash-chained audit ledger.
 */
export class AuditLedger {
  /**
   * @param {string|null} [filePath=null]
   */
  constructor(filePath = null) {
    this.filePath = typeof filePath === 'string' && filePath.trim().length > 0 ? path.resolve(filePath) : null;
    this.entries = [];
    this.seq = 1;
    this.prevHash = 'GENESIS';

    if (this.filePath) {
      assertNotSymlink(this.filePath);
    }
    if (this.filePath && fs.existsSync(this.filePath)) {
      const content = fs.readFileSync(this.filePath, 'utf8');
      const lines = content.split(/\r?\n/).filter((line) => line.trim().length > 0);
      let lastValid = null;
      for (const line of lines) {
        try {
          const parsed = JSON.parse(line);
          if (
            parsed &&
            typeof parsed === 'object' &&
            !Array.isArray(parsed) &&
            Number.isInteger(parsed.seq) &&
            typeof parsed.entryHash === 'string' &&
            parsed.entryHash.length > 0
          ) {
            this.entries.push(parsed);
            lastValid = parsed;
          }
        } catch {
          // Skip malformed trailing/corrupt lines when determining resume anchor; verifyLedgerFile catches them.
        }
      }
      if (lastValid) {
        this.seq = lastValid.seq + 1;
        this.prevHash = lastValid.entryHash;
      }
    }
  }

  /**
   * Appends a redacted, hash-chained entry to memory and optional JSONL file.
   * @param {{ event?: string, decision?: string|null, tool?: string|null, args?: any, reason?: string|null, metadata?: any }} [record={}]
   * @returns {object}
   */
  append({ event = 'event', decision = null, tool = null, args = null, reason = null, metadata = null } = {}) {
    const payload = {
      seq: this.seq,
      ts: new Date().toISOString(),
      event: String(event || 'event'),
      decision: decision != null ? String(decision) : null,
      tool: tool != null ? String(tool) : null,
      redactedArgs: redactValue(args ?? null),
      reason: reason != null ? redactSecrets(String(reason)) : null,
      metadata: redactValue(metadata ?? null),
      prevHash: this.prevHash,
    };

    const entryHash = computeEntryHash(payload);
    const entry = {
      ...payload,
      entryHash,
    };

    this.seq += 1;
    this.prevHash = entryHash;
    this.entries.push(entry);

    if (this.filePath) {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      assertNotSymlink(this.filePath);
      fs.appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, 'utf8');
    }

    return entry;
  }
}

/**
 * Verifies an array of JSONL ledger lines for parsing, sequence continuity, prevHash chaining, and SHA-256 integrity.
 * @param {string[]|string} lines
 * @returns {{ ok: boolean, entriesChecked: number, errors: string[] }}
 */
export function verifyLedgerLines(lines) {
  const rawList = Array.isArray(lines)
    ? lines
    : typeof lines === 'string'
      ? lines.split(/\r?\n/)
      : null;

  if (!rawList) {
    return {
      ok: false,
      entriesChecked: 0,
      errors: ['Invalid ledger input: expected array of lines or string'],
    };
  }

  const nonEmpty = rawList.filter((line) => typeof line === 'string' && line.trim().length > 0);
  const errors = [];
  let expectedSeq = 1;
  let expectedPrevHash = 'GENESIS';
  let entriesChecked = 0;

  for (let i = 0; i < nonEmpty.length; i++) {
    const lineNum = i + 1;
    let entry;
    try {
      entry = JSON.parse(nonEmpty[i]);
    } catch (err) {
      errors.push(`Entry ${lineNum}: invalid JSON (${err.message})`);
      expectedSeq += 1;
      continue;
    }

    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      errors.push(`Entry ${lineNum}: expected JSON object`);
      expectedSeq += 1;
      continue;
    }

    entriesChecked += 1;

    if (entry.seq !== expectedSeq) {
      errors.push(`Entry ${lineNum}: sequence mismatch (expected ${expectedSeq}, got ${entry.seq})`);
    }

    if (entry.prevHash !== expectedPrevHash) {
      errors.push(
        `Entry ${lineNum}: prevHash mismatch (expected ${expectedPrevHash}, got ${entry.prevHash})`,
      );
    }

    if (typeof entry.entryHash !== 'string' || entry.entryHash.length === 0) {
      errors.push(`Entry ${lineNum}: missing entryHash`);
    } else {
      const recomputed = computeEntryHash(entry);
      if (entry.entryHash !== recomputed) {
        errors.push(
          `Entry ${lineNum}: entryHash integrity check failed (expected ${recomputed}, got ${entry.entryHash})`,
        );
      }
      expectedPrevHash = entry.entryHash;
    }

    expectedSeq += 1;
  }

  return {
    ok: errors.length === 0,
    entriesChecked,
    errors,
  };
}

/**
 * Verifies a JSONL audit ledger file on disk.
 * @param {string} filePath
 * @returns {{ ok: boolean, entriesChecked: number, errors: string[] }}
 */
export function verifyLedgerFile(filePath) {
  if (typeof filePath !== 'string' || filePath.trim().length === 0) {
    return { ok: false, entriesChecked: 0, errors: ['Invalid ledger file path'] };
  }
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    return { ok: false, entriesChecked: 0, errors: [`Ledger file not found: ${resolved}`] };
  }
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) {
    return { ok: false, entriesChecked: 0, errors: [`Refusing to read symlink ledger: ${resolved}`] };
  }
  const content = fs.readFileSync(resolved, 'utf8');
  return verifyLedgerLines(content);
}
