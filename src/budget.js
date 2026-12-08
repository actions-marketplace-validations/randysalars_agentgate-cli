/**
 * AgentGate atomic reserve-before-act budget, concurrency, call-count, and loop circuit breaker.
 * Pure Node.js ESM, zero external dependencies.
 */

import { createHash, randomUUID } from 'node:crypto';
import { canonicalize } from './lock.js';

const DEFAULT_BUDGET = {
  maxUsd: 5.0,
  maxCalls: 100,
  maxConcurrent: 4,
  maxConsecutiveRepeats: 3,
  defaultCallCostUsd: 0.05,
  toolCosts: {},
};

function roundUsd(amount) {
  return Math.round(amount * 1e9) / 1e9;
}

function sha256Hex(input) {
  return createHash('sha256').update(String(input), 'utf8').digest('hex');
}

function resolveFiniteNonNegative(val, fallback) {
  return typeof val === 'number' && Number.isFinite(val) && val >= 0 ? val : fallback;
}

function resolvePositiveFinite(val, fallback) {
  return typeof val === 'number' && Number.isFinite(val) && val > 0 ? val : fallback;
}

function resolvePositiveInt(val, fallback) {
  return Number.isInteger(val) && val > 0 ? val : fallback;
}

/**
 * Synchronous reserve-before-act budget & loop guard.
 */
export class BudgetGuard {
  /**
   * @param {object} [options={}]
   */
  constructor(options = {}) {
    const src = options && typeof options === 'object' && options.budget && typeof options.budget === 'object'
      ? { ...options.budget, ...options }
      : options || {};

    this.maxUsd = resolvePositiveFinite(src.maxUsd, DEFAULT_BUDGET.maxUsd);
    this.maxCalls = resolvePositiveInt(src.maxCalls, DEFAULT_BUDGET.maxCalls);
    this.maxConcurrent = resolvePositiveInt(src.maxConcurrent, DEFAULT_BUDGET.maxConcurrent);
    this.maxConsecutiveRepeats = resolvePositiveInt(
      src.maxConsecutiveRepeats,
      DEFAULT_BUDGET.maxConsecutiveRepeats,
    );
    this.defaultCallCostUsd = resolveFiniteNonNegative(
      src.defaultCallCostUsd,
      DEFAULT_BUDGET.defaultCallCostUsd,
    );
    this.toolCosts =
      src.toolCosts && typeof src.toolCosts === 'object' && !Array.isArray(src.toolCosts)
        ? { ...src.toolCosts }
        : {};

    this.spentUsd = 0;
    this.reservedUsd = 0;
    this.totalCalls = 0;
    this.activeConcurrent = 0;
    this.stopSwitchTripped = false;
    this.stopReason = null;

    this._lastSignature = null;
    this._consecutiveCount = 0;
    this._recentSignatures = [];
    this._reservations = new Map();
    this._seq = 1;
  }

  _hasAlternatingLoop(nextSignature) {
    // Detect repeating 2-step cycles (A -> B -> A -> B ...) exceeding maxConsecutiveRepeats pairs
    const cycleLen = 2;
    const minEntries = this.maxConsecutiveRepeats * cycleLen;
    if (this._recentSignatures.length < minEntries) return false;
    const candidate = [...this._recentSignatures.slice(-minEntries), nextSignature];
    const sigA = candidate[0];
    const sigB = candidate[1];
    if (sigA === sigB) return false;
    for (let i = 0; i < candidate.length; i++) {
      const expected = i % 2 === 0 ? sigA : sigB;
      if (candidate[i] !== expected) return false;
    }
    return true;
  }

  /**
   * Resolves estimated cost for a tool call.
   * @param {string} toolName
   * @param {number|undefined} estimatedUsd
   * @returns {number}
   */
  _resolveCost(toolName, estimatedUsd) {
    if (typeof estimatedUsd === 'number' && Number.isFinite(estimatedUsd) && estimatedUsd >= 0) {
      return estimatedUsd;
    }
    if (
      typeof toolName === 'string' &&
      typeof this.toolCosts[toolName] === 'number' &&
      Number.isFinite(this.toolCosts[toolName]) &&
      this.toolCosts[toolName] >= 0
    ) {
      return this.toolCosts[toolName];
    }
    return this.defaultCallCostUsd;
  }

  /**
   * Atomically validates limits and reserves budget/concurrency before executing a tool call.
   * @param {{ toolName?: string, args?: any, estimatedUsd?: number }} [params={}]
   * @returns {{ ok: true, reservationId: string, estimatedUsd: number } | { ok: false, code: string, reason: string }}
   */
  reserve({ toolName = '', args = {}, estimatedUsd } = {}) {
    if (this.stopSwitchTripped) {
      return {
        ok: false,
        code: 'STOP_SWITCH',
        reason: this.stopReason || 'Emergency stop switch is tripped',
      };
    }

    if (this.activeConcurrent >= this.maxConcurrent) {
      return {
        ok: false,
        code: 'CONCURRENCY_LIMIT',
        reason: `Active concurrency limit reached (${this.activeConcurrent}/${this.maxConcurrent})`,
      };
    }

    if (this.totalCalls >= this.maxCalls) {
      return {
        ok: false,
        code: 'CALL_LIMIT',
        reason: `Maximum call limit reached (${this.totalCalls}/${this.maxCalls})`,
      };
    }

    const cost = this._resolveCost(toolName, estimatedUsd);
    if (this.spentUsd + this.reservedUsd + cost > this.maxUsd + 1e-9) {
      return {
        ok: false,
        code: 'BUDGET_EXCEEDED',
        reason: `Budget exceeded: spent ($${this.spentUsd.toFixed(4)}) + reserved ($${this.reservedUsd.toFixed(4)}) + call ($${cost.toFixed(4)}) > max ($${this.maxUsd.toFixed(4)})`,
      };
    }

    const signature = sha256Hex(
      canonicalize({
        toolName: typeof toolName === 'string' ? toolName : String(toolName ?? ''),
        args: args ?? {},
      }),
    );

    const nextConsecutive = signature === this._lastSignature ? this._consecutiveCount + 1 : 1;
    if (signature === this._lastSignature && this._consecutiveCount + 1 > this.maxConsecutiveRepeats) {
      return {
        ok: false,
        code: 'LOOP_DETECTED',
        reason: `Loop detected: "${toolName}" called with identical arguments more than ${this.maxConsecutiveRepeats} consecutive times`,
      };
    }

    if (this._hasAlternatingLoop(signature)) {
      return {
        ok: false,
        code: 'LOOP_DETECTED',
        reason: `Loop detected: alternating call cycle involving "${toolName}" exceeded ${this.maxConsecutiveRepeats} repetitions`,
      };
    }

    const reservationId = `res_${this._seq++}_${randomUUID().slice(0, 8)}`;
    this.activeConcurrent += 1;
    this.totalCalls += 1;
    this.reservedUsd = roundUsd(this.reservedUsd + cost);
    this._lastSignature = signature;
    this._consecutiveCount = nextConsecutive;
    this._recentSignatures.push(signature);
    const maxWindow = Math.max(20, this.maxConsecutiveRepeats * 4);
    if (this._recentSignatures.length > maxWindow) {
      this._recentSignatures.splice(0, this._recentSignatures.length - maxWindow);
    }

    this._reservations.set(reservationId, {
      reservationId,
      toolName: String(toolName || ''),
      estimatedUsd: cost,
      signature,
    });

    return {
      ok: true,
      reservationId,
      estimatedUsd: cost,
    };
  }

  /**
   * Settles a completed call reservation, converting reserved USD into actual spent USD.
   * Idempotent.
   * @param {string} reservationId
   * @param {number} [actualUsd]
   * @returns {boolean}
   */
  commit(reservationId, actualUsd) {
    const entry = this._reservations.get(reservationId);
    if (!entry) return false;
    this._reservations.delete(reservationId);

    this.activeConcurrent = Math.max(0, this.activeConcurrent - 1);
    this.reservedUsd = Math.max(0, roundUsd(this.reservedUsd - entry.estimatedUsd));

    const finalUsd =
      typeof actualUsd === 'number' && Number.isFinite(actualUsd) && actualUsd >= 0
        ? actualUsd
        : entry.estimatedUsd;
    this.spentUsd = roundUsd(this.spentUsd + finalUsd);
    return true;
  }

  /**
   * Releases a reservation without charging spentUsd (e.g. failed or upstream-errored calls).
   * Idempotent.
   * @param {string} reservationId
   * @returns {boolean}
   */
  release(reservationId) {
    const entry = this._reservations.get(reservationId);
    if (!entry) return false;
    this._reservations.delete(reservationId);

    this.activeConcurrent = Math.max(0, this.activeConcurrent - 1);
    this.totalCalls = Math.max(0, this.totalCalls - 1);
    this.reservedUsd = Math.max(0, roundUsd(this.reservedUsd - entry.estimatedUsd));

    if (this._recentSignatures.length > 0 && this._recentSignatures[this._recentSignatures.length - 1] === entry.signature) {
      this._recentSignatures.pop();
      if (this._lastSignature === entry.signature) {
        this._consecutiveCount = Math.max(0, this._consecutiveCount - 1);
        if (this._consecutiveCount === 0) {
          this._lastSignature = this._recentSignatures[this._recentSignatures.length - 1] ?? null;
          if (this._lastSignature) {
            let count = 0;
            for (let i = this._recentSignatures.length - 1; i >= 0 && this._recentSignatures[i] === this._lastSignature; i--) {
              count += 1;
            }
            this._consecutiveCount = count;
          }
        }
      }
    }
    return true;
  }

  /**
   * Trips the emergency stop switch, blocking all future reservations until reset.
   * @param {string} [reason='Manual stop switch triggered']
   */
  tripStopSwitch(reason = 'Manual stop switch triggered') {
    this.stopSwitchTripped = true;
    this.stopReason = String(reason || 'Manual stop switch triggered');
  }

  /**
   * Resets the emergency stop switch.
   */
  resetStopSwitch() {
    this.stopSwitchTripped = false;
    this.stopReason = null;
  }

  /**
   * Returns a snapshot of current budget and concurrency state.
   * @returns {object}
   */
  getStatus() {
    return {
      spentUsd: this.spentUsd,
      reservedUsd: this.reservedUsd,
      remainingUsd: Math.max(0, roundUsd(this.maxUsd - this.spentUsd - this.reservedUsd)),
      totalCalls: this.totalCalls,
      maxCalls: this.maxCalls,
      activeConcurrent: this.activeConcurrent,
      maxConcurrent: this.maxConcurrent,
      maxUsd: this.maxUsd,
      maxConsecutiveRepeats: this.maxConsecutiveRepeats,
      stopSwitchTripped: this.stopSwitchTripped,
      stopReason: this.stopReason,
    };
  }
}
