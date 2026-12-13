/**
 * AgentGate deterministic runtime policy engine, env sanitizer, and Claude hook formatter.
 * Pure Node.js ESM, zero external dependencies.
 */

import fs from 'node:fs';
import path from 'node:path';
import { findSecrets, scanCommand, scanToolText } from './rules.js';

const MAX_POLICY_FILE_BYTES = 1024 * 1024;
const MAX_PATTERN_LENGTH = 512;
const MAX_TOOL_NAME_LENGTH = 256;
const MAX_ARG_DEPTH = 12;
const MAX_ARG_NODES = 1000;
const MAX_ARG_STRING_LENGTH = 65536;

const SHELL_CHAIN_RE = /(?:[;\r\n`|]|&&|\|\||\$\()/;
const SENSITIVE_ENV_KEY_RE =
  /(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|(?:^|_)PASS(?:$|_)|CREDENTIAL|AUTH|PRIVATE|DATABASE_URL|DB_URL|POSTGRES|RAILWAY|STRIPE|SUPABASE|SLACK|AWS_|OPENAI_|ANTHROPIC_|GEMINI_|GITHUB_|CLOUDFLARE_)/i;

export const DEFAULT_POLICY = {
  version: 1,
  budget: {
    maxUsd: 5.0,
    maxCalls: 100,
    maxConcurrent: 4,
    maxConsecutiveRepeats: 3,
    defaultCallCostUsd: 0.05,
    toolCosts: {},
  },
  firewall: {
    blockDestructiveCommands: true,
    scanToolArguments: true,
    blockPromptInjection: true,
  },
  tools: {
    allow: [],
    deny: [],
    requireApproval: [],
  },
  commands: {
    allowPatterns: [],
    denyPatterns: [],
  },
  env: {
    stripSensitive: true,
    allowlist: ['PATH', 'HOME', 'USER', 'SHELL', 'TERM', 'LANG', 'LC_ALL', 'TMPDIR', 'NODE_ENV'],
    denyPatterns: [
      'KEY',
      'SECRET',
      'TOKEN',
      'PASSWORD',
      'PASSWD',
      'DATABASE_URL',
      'DB_URL',
      'POSTGRES',
      'RAILWAY',
      'STRIPE',
      'AWS_',
      'OPENAI_',
      'ANTHROPIC_',
      'GEMINI_',
      'GITHUB_',
      'CLOUDFLARE_',
    ],
  },
};

function isPlainObject(val) {
  return Boolean(val) && typeof val === 'object' && !Array.isArray(val);
}

function cloneDefaultPolicy() {
  return {
    version: DEFAULT_POLICY.version,
    budget: {
      ...DEFAULT_POLICY.budget,
      toolCosts: { ...DEFAULT_POLICY.budget.toolCosts },
    },
    firewall: { ...DEFAULT_POLICY.firewall },
    tools: {
      allow: [...DEFAULT_POLICY.tools.allow],
      deny: [...DEFAULT_POLICY.tools.deny],
      requireApproval: [...DEFAULT_POLICY.tools.requireApproval],
    },
    commands: {
      allowPatterns: [...DEFAULT_POLICY.commands.allowPatterns],
      denyPatterns: [...DEFAULT_POLICY.commands.denyPatterns],
    },
    env: {
      stripSensitive: DEFAULT_POLICY.env.stripSensitive,
      allowlist: [...DEFAULT_POLICY.env.allowlist],
      denyPatterns: [...DEFAULT_POLICY.env.denyPatterns],
    },
  };
}

function assertPositiveFinite(value, fieldName) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new Error(`Invalid policy field "${fieldName}": expected positive finite number`);
  }
}

function assertNonNegativeFinite(value, fieldName) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new Error(`Invalid policy field "${fieldName}": expected non-negative finite number`);
  }
}

function assertPositiveInt(value, fieldName) {
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`Invalid policy field "${fieldName}": expected positive integer`);
  }
}

function assertStringArray(arr, fieldName, maxLen = MAX_TOOL_NAME_LENGTH) {
  if (!Array.isArray(arr)) {
    throw new Error(`Invalid policy field "${fieldName}": expected array of strings`);
  }
  const out = [];
  for (let i = 0; i < arr.length; i++) {
    const item = arr[i];
    if (typeof item !== 'string' || item.trim().length === 0) {
      throw new Error(`Invalid policy field "${fieldName}[${i}]": expected non-empty string`);
    }
    if (item.length > maxLen) {
      throw new Error(`Invalid policy field "${fieldName}[${i}]": exceeds max length ${maxLen}`);
    }
    out.push(item);
  }
  return out;
}

function assertRegexArray(arr, fieldName) {
  const strings = assertStringArray(arr, fieldName, MAX_PATTERN_LENGTH);
  for (let i = 0; i < strings.length; i++) {
    try {
      new RegExp(strings[i]);
    } catch (err) {
      throw new Error(`Invalid regex in policy field "${fieldName}[${i}]": ${err.message}`);
    }
  }
  return strings;
}

/**
 * Validates and merges a policy object over DEFAULT_POLICY.
 * @param {object} obj
 * @returns {object}
 */
export function validatePolicy(obj) {
  if (!isPlainObject(obj)) {
    throw new Error('Invalid policy: expected a plain JSON object');
  }

  const merged = cloneDefaultPolicy();

  if (obj.version !== undefined) {
    assertPositiveInt(obj.version, 'version');
    if (obj.version !== 1) {
      throw new Error(`Unsupported policy version "${obj.version}": expected 1`);
    }
    merged.version = obj.version;
  }

  if (obj.budget !== undefined) {
    if (!isPlainObject(obj.budget)) {
      throw new Error('Invalid policy field "budget": expected object');
    }
    if (obj.budget.maxUsd !== undefined) {
      assertPositiveFinite(obj.budget.maxUsd, 'budget.maxUsd');
      merged.budget.maxUsd = obj.budget.maxUsd;
    }
    if (obj.budget.maxCalls !== undefined) {
      assertPositiveInt(obj.budget.maxCalls, 'budget.maxCalls');
      merged.budget.maxCalls = obj.budget.maxCalls;
    }
    if (obj.budget.maxConcurrent !== undefined) {
      assertPositiveInt(obj.budget.maxConcurrent, 'budget.maxConcurrent');
      merged.budget.maxConcurrent = obj.budget.maxConcurrent;
    }
    if (obj.budget.maxConsecutiveRepeats !== undefined) {
      assertPositiveInt(obj.budget.maxConsecutiveRepeats, 'budget.maxConsecutiveRepeats');
      merged.budget.maxConsecutiveRepeats = obj.budget.maxConsecutiveRepeats;
    }
    if (obj.budget.defaultCallCostUsd !== undefined) {
      assertNonNegativeFinite(obj.budget.defaultCallCostUsd, 'budget.defaultCallCostUsd');
      merged.budget.defaultCallCostUsd = obj.budget.defaultCallCostUsd;
    }
    if (obj.budget.toolCosts !== undefined) {
      if (!isPlainObject(obj.budget.toolCosts)) {
        throw new Error('Invalid policy field "budget.toolCosts": expected object');
      }
      const validatedCosts = {};
      for (const [tool, cost] of Object.entries(obj.budget.toolCosts)) {
        if (!tool || tool.length > MAX_TOOL_NAME_LENGTH) {
          throw new Error(`Invalid tool name in "budget.toolCosts": "${tool}"`);
        }
        assertNonNegativeFinite(cost, `budget.toolCosts.${tool}`);
        validatedCosts[tool] = cost;
      }
      merged.budget.toolCosts = validatedCosts;
    }
  }

  if (obj.firewall !== undefined) {
    if (!isPlainObject(obj.firewall)) {
      throw new Error('Invalid policy field "firewall": expected object');
    }
    for (const key of ['blockDestructiveCommands', 'scanToolArguments', 'blockPromptInjection']) {
      if (obj.firewall[key] !== undefined) {
        if (typeof obj.firewall[key] !== 'boolean') {
          throw new Error(`Invalid policy field "firewall.${key}": expected boolean`);
        }
        merged.firewall[key] = obj.firewall[key];
      }
    }
  }

  if (obj.tools !== undefined) {
    if (!isPlainObject(obj.tools)) {
      throw new Error('Invalid policy field "tools": expected object');
    }
    if (obj.tools.allow !== undefined) {
      merged.tools.allow = assertStringArray(obj.tools.allow, 'tools.allow');
    }
    if (obj.tools.deny !== undefined) {
      merged.tools.deny = assertStringArray(obj.tools.deny, 'tools.deny');
    }
    if (obj.tools.requireApproval !== undefined) {
      merged.tools.requireApproval = assertStringArray(obj.tools.requireApproval, 'tools.requireApproval');
    }
  }

  if (obj.commands !== undefined) {
    if (!isPlainObject(obj.commands)) {
      throw new Error('Invalid policy field "commands": expected object');
    }
    if (obj.commands.allowPatterns !== undefined) {
      merged.commands.allowPatterns = assertRegexArray(obj.commands.allowPatterns, 'commands.allowPatterns');
    }
    if (obj.commands.denyPatterns !== undefined) {
      merged.commands.denyPatterns = assertRegexArray(obj.commands.denyPatterns, 'commands.denyPatterns');
    }
  }

  if (obj.env !== undefined) {
    if (!isPlainObject(obj.env)) {
      throw new Error('Invalid policy field "env": expected object');
    }
    if (obj.env.stripSensitive !== undefined) {
      if (typeof obj.env.stripSensitive !== 'boolean') {
        throw new Error('Invalid policy field "env.stripSensitive": expected boolean');
      }
      merged.env.stripSensitive = obj.env.stripSensitive;
    }
    if (obj.env.allowlist !== undefined) {
      merged.env.allowlist = assertStringArray(obj.env.allowlist, 'env.allowlist');
    }
    if (obj.env.denyPatterns !== undefined) {
      merged.env.denyPatterns = assertStringArray(obj.env.denyPatterns, 'env.denyPatterns');
    }
  }

  return merged;
}

/**
 * Loads, parses, and validates a policy JSON file.
 * @param {string} policyPath
 * @returns {object}
 */
export function loadPolicy(policyPath) {
  if (typeof policyPath !== 'string' || policyPath.trim().length === 0) {
    throw new Error('Invalid policyPath: expected non-empty path string');
  }
  const resolved = path.resolve(policyPath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing to load policy from symlink: ${resolved}`);
  }
  if (!stat.isFile()) {
    throw new Error(`Policy path is not a file: ${resolved}`);
  }
  if (stat.size > MAX_POLICY_FILE_BYTES) {
    throw new Error(`Policy file exceeds maximum size (${MAX_POLICY_FILE_BYTES} bytes): ${resolved}`);
  }
  const raw = fs.readFileSync(resolved, 'utf8');
  const parsed = JSON.parse(raw);
  return validatePolicy(parsed);
}

function normalizeRuntimePolicy(policy) {
  if (!policy || policy === DEFAULT_POLICY) return DEFAULT_POLICY;
  return {
    version: policy.version ?? DEFAULT_POLICY.version,
    budget: { ...DEFAULT_POLICY.budget, ...(policy.budget || {}) },
    firewall: { ...DEFAULT_POLICY.firewall, ...(policy.firewall || {}) },
    tools: { ...DEFAULT_POLICY.tools, ...(policy.tools || {}) },
    commands: { ...DEFAULT_POLICY.commands, ...(policy.commands || {}) },
    env: { ...DEFAULT_POLICY.env, ...(policy.env || {}) },
  };
}

function compileSafeRegex(pattern) {
  if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > MAX_PATTERN_LENGTH) {
    return null;
  }
  try {
    return new RegExp(pattern);
  } catch {
    return null;
  }
}

function compileGlobMatcher(pattern) {
  if (typeof pattern !== 'string' || pattern.length === 0) return null;
  if (pattern === '*') return () => true;
  if (!pattern.includes('*')) return (value) => value === pattern;
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  const re = new RegExp(`^${escaped}$`);
  return (value) => re.test(value);
}

function compilePatternList(patterns) {
  const list = [];
  for (const pat of patterns || []) {
    list.push({ pattern: pat, re: compileSafeRegex(pat) });
  }
  return list;
}

function compileGlobList(patterns) {
  const list = [];
  for (const pat of patterns || []) {
    list.push({ pattern: pat, test: compileGlobMatcher(pat) });
  }
  return list;
}

function buildCompiledPolicy(policy) {
  const effective = normalizeRuntimePolicy(policy);
  return {
    effective,
    commandDenyMatchers: compilePatternList(effective.commands.denyPatterns),
    commandAllowMatchers: compilePatternList(effective.commands.allowPatterns),
    toolDenyMatchers: compileGlobList(effective.tools.deny),
    toolAllowMatchers: compileGlobList(effective.tools.allow),
    toolApprovalMatchers: compileGlobList(effective.tools.requireApproval),
    envAllowSet: new Set(effective.env.allowlist || []),
    envDenySubstrings: (effective.env.denyPatterns || []).map((s) => s.toUpperCase()),
    envStripSensitive: effective.env.stripSensitive !== false,
  };
}

const DEFAULT_COMPILED_POLICY = buildCompiledPolicy(DEFAULT_POLICY);
const COMPILED_POLICY_CACHE = new WeakMap();

function getCompiledPolicy(policy) {
  if (!policy || typeof policy !== 'object' || policy === DEFAULT_POLICY) {
    return DEFAULT_COMPILED_POLICY;
  }
  let cached = COMPILED_POLICY_CACHE.get(policy);
  if (!cached) {
    cached = buildCompiledPolicy(policy);
    COMPILED_POLICY_CACHE.set(policy, cached);
  }
  return cached;
}

/**
 * Evaluates a shell/SQL/git/cloud command string against policy and firewall rules.
 * Priority: explicit deny > firewall rules > allowPatterns.
 * @param {string} command
 * @param {object} [policy=DEFAULT_POLICY]
 * @returns {{ decision: 'allow'|'deny'|'require_approval', reason: string, matchedRules: Array<object> }}
 */
export function evaluateCommand(command, policy = DEFAULT_POLICY) {
  const compiled = getCompiledPolicy(policy);
  const effective = compiled.effective;
  if (typeof command !== 'string' || command.trim().length === 0) {
    return {
      decision: 'deny',
      reason: 'Empty or invalid command',
      matchedRules: [{ id: 'POLICY-CMD-INVALID', action: 'deny', title: 'Empty or invalid command' }],
    };
  }

  const matchedRules = [];

  // 1. Custom denyPatterns always win first
  for (const matcher of compiled.commandDenyMatchers) {
    if (matcher.re && matcher.re.test(command)) {
      matchedRules.push({
        id: 'POLICY-CMD-DENY',
        severity: 'critical',
        action: 'deny',
        title: `Matched policy commands.denyPatterns (${matcher.pattern})`,
        pattern: matcher.pattern,
      });
    }
  }

  if (matchedRules.length > 0) {
    return {
      decision: 'deny',
      reason: matchedRules[0].title,
      matchedRules,
    };
  }

  // 2. Built-in destructive command firewall
  if (effective.firewall.blockDestructiveCommands) {
    const findings = scanCommand(command);
    if (findings.length > 0) {
      matchedRules.push(...findings);
      const hasDeny = findings.some((f) => f.action === 'deny');
      const primary = hasDeny ? findings.find((f) => f.action === 'deny') : findings[0];
      return {
        decision: hasDeny ? 'deny' : 'require_approval',
        reason: `${primary.id}: ${primary.title}`,
        matchedRules,
      };
    }
  }

  // 3. Custom allowPatterns (when non-empty, acts as command allowlist)
  if (compiled.commandAllowMatchers.length > 0) {
    if (SHELL_CHAIN_RE.test(command)) {
      const rule = {
        id: 'CMD_SHELL_CHAIN_DENIED',
        severity: 'high',
        action: 'deny',
        title: 'Command contains shell chaining or substitution operators not permitted with commands.allowPatterns',
      };
      return {
        decision: 'deny',
        reason: rule.title,
        matchedRules: [rule],
      };
    }
    const matchedAllow = compiled.commandAllowMatchers.find((matcher) =>
      Boolean(matcher.re && matcher.re.test(command)),
    );
    if (!matchedAllow) {
      const rule = {
        id: 'CMD_NOT_ALLOWLISTED',
        severity: 'high',
        action: 'deny',
        title: 'Command did not match policy commands.allowPatterns',
      };
      return {
        decision: 'deny',
        reason: rule.title,
        matchedRules: [rule],
      };
    }
  }

  return {
    decision: 'allow',
    reason: 'Command allowed by policy',
    matchedRules: [],
  };
}

function collectArgStrings(node, keyName, pathLabel, depth, state, out) {
  if (depth > MAX_ARG_DEPTH) {
    state.truncated = true;
    state.truncationReason = `Tool arguments exceeded maximum nesting depth (${MAX_ARG_DEPTH}) at "${pathLabel}"`;
    return;
  }
  if (state.nodes >= MAX_ARG_NODES) {
    state.truncated = true;
    state.truncationReason = `Tool arguments exceeded maximum inspected node count (${MAX_ARG_NODES})`;
    return;
  }
  state.nodes++;

  if (typeof node === 'string') {
    if (node.length > MAX_ARG_STRING_LENGTH) {
      state.truncated = true;
      state.truncationReason = `Tool argument "${pathLabel}" exceeded maximum string length (${MAX_ARG_STRING_LENGTH} chars)`;
      out.push({ keyName: keyName || '', path: pathLabel, value: node.slice(0, MAX_ARG_STRING_LENGTH) });
      return;
    }
    out.push({ keyName: keyName || '', path: pathLabel, value: node });
    return;
  }

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      if (state.nodes >= MAX_ARG_NODES) {
        state.truncated = true;
        state.truncationReason = `Tool arguments exceeded maximum inspected node count (${MAX_ARG_NODES})`;
        break;
      }
      collectArgStrings(node[i], keyName, `${pathLabel}[${i}]`, depth + 1, state, out);
    }
    return;
  }

  if (node && typeof node === 'object') {
    if (state.seen.has(node)) return;
    state.seen.add(node);
    for (const [k, v] of Object.entries(node)) {
      if (state.nodes >= MAX_ARG_NODES) {
        state.truncated = true;
        state.truncationReason = `Tool arguments exceeded maximum inspected node count (${MAX_ARG_NODES})`;
        break;
      }
      collectArgStrings(v, k, pathLabel ? `${pathLabel}.${k}` : k, depth + 1, state, out);
    }
  }
}

/**
 * Evaluates an MCP/agent tool call and its arguments against policy and firewall rules.
 * Priority: deny > require_approval > allow.
 * @param {string} toolName
 * @param {object} [args={}]
 * @param {object} [policy=DEFAULT_POLICY]
 * @returns {{ decision: 'allow'|'deny'|'require_approval', reason: string, matchedRules: Array<object> }}
 */
export function evaluateToolCall(toolName, args = {}, policy = DEFAULT_POLICY) {
  const compiled = getCompiledPolicy(policy);
  const effective = compiled.effective;

  if (typeof toolName !== 'string' || toolName.trim().length === 0) {
    return {
      decision: 'deny',
      reason: 'Missing or invalid tool name',
      matchedRules: [{ id: 'POLICY-TOOL-INVALID', action: 'deny', title: 'Missing or invalid tool name' }],
    };
  }

  const name = toolName.trim();
  const matchedRules = [];

  // 1. Explicit tool deny list (glob/exact)
  for (const matcher of compiled.toolDenyMatchers) {
    if (matcher.test && matcher.test(name)) {
      matchedRules.push({
        id: 'POLICY-TOOL-DENY',
        severity: 'critical',
        action: 'deny',
        title: `Tool "${name}" matches deny rule "${matcher.pattern}"`,
        pattern: matcher.pattern,
      });
    }
  }
  if (matchedRules.length > 0) {
    return {
      decision: 'deny',
      reason: matchedRules[0].title,
      matchedRules,
    };
  }

  // 2. Non-empty tool allowlist
  if (compiled.toolAllowMatchers.length > 0) {
    const isAllowed = compiled.toolAllowMatchers.some((matcher) => Boolean(matcher.test && matcher.test(name)));
    if (!isAllowed) {
      const rule = {
        id: 'TOOL_NOT_ALLOWLISTED',
        severity: 'high',
        action: 'deny',
        title: `TOOL_NOT_ALLOWLISTED: Tool "${name}" is not in policy.tools.allow`,
      };
      return {
        decision: 'deny',
        reason: rule.title,
        matchedRules: [rule],
      };
    }
  }

  // 3. Tool requireApproval list (collect, but do not return before inspecting args for deny)
  for (const matcher of compiled.toolApprovalMatchers) {
    if (matcher.test && matcher.test(name)) {
      matchedRules.push({
        id: 'POLICY-TOOL-APPROVAL',
        severity: 'medium',
        action: 'require_approval',
        title: `Tool "${name}" requires approval per rule "${matcher.pattern}"`,
        pattern: matcher.pattern,
      });
    }
  }

  // 4. Inspect string values inside args (fail closed if depth/node/length limits exceeded)
  const argStrings = [];
  const collectState = { nodes: 0, seen: new WeakSet(), truncated: false, truncationReason: '' };
  collectArgStrings(args, '', 'args', 0, collectState, argStrings);

  if (collectState.truncated && (effective.firewall.scanToolArguments || effective.firewall.blockPromptInjection)) {
    matchedRules.push({
      id: 'POLICY-ARG-LIMIT-EXCEEDED',
      severity: 'high',
      action: 'deny',
      title: collectState.truncationReason || 'Tool arguments exceeded firewall inspection bounds',
    });
  }

  for (const entry of argStrings) {
    if (effective.firewall.scanToolArguments) {
      // Check custom denyPatterns across all scanned string arguments
      for (const matcher of compiled.commandDenyMatchers) {
        if (matcher.re && matcher.re.test(entry.value)) {
          matchedRules.push({
            id: 'POLICY-CMD-DENY',
            severity: 'critical',
            action: 'deny',
            title: `Argument "${entry.path}" matched policy commands.denyPatterns (${matcher.pattern})`,
            path: entry.path,
            pattern: matcher.pattern,
          });
        }
      }

      // Scan command/shell/sql/script fields AND any string matching destructive command rules
      if (effective.firewall.blockDestructiveCommands !== false) {
        const cmdFindings = scanCommand(entry.value);
        for (const f of cmdFindings) {
          matchedRules.push({
            ...f,
            path: entry.path,
          });
        }
      }
    }

    if (effective.firewall.blockPromptInjection) {
      const injFindings = scanToolText(entry.value, entry.path || name);
      for (const f of injFindings) {
        matchedRules.push({
          ...f,
          action: 'deny',
          path: entry.path,
        });
      }
    }
  }

  // Priority: deny > require_approval > allow
  const denyRules = matchedRules.filter((r) => r.action === 'deny');
  if (denyRules.length > 0) {
    const primary = denyRules[0];
    return {
      decision: 'deny',
      reason: `${primary.id}: ${primary.title}`,
      matchedRules,
    };
  }

  const approvalRules = matchedRules.filter((r) => r.action === 'require_approval');
  if (approvalRules.length > 0) {
    const primary = approvalRules[0];
    return {
      decision: 'require_approval',
      reason: `${primary.id}: ${primary.title}`,
      matchedRules,
    };
  }

  return {
    decision: 'allow',
    reason: `Tool "${name}" allowed by policy`,
    matchedRules: [],
  };
}

/**
 * Strips sensitive environment variables before spawning child MCP/CLI processes.
 * @param {object} envObj
 * @param {object} [policy=DEFAULT_POLICY]
 * @returns {{ env: Record<string, string>, strippedKeys: string[] }}
 */
export function sanitizeEnv(envObj, policy = DEFAULT_POLICY) {
  const {
    envAllowSet: allowSet,
    envDenySubstrings: denySubstrings,
    envStripSensitive: stripSensitive,
  } = getCompiledPolicy(policy);

  const env = {};
  const strippedKeys = [];

  for (const [key, rawVal] of Object.entries(envObj || {})) {
    if (rawVal === undefined || rawVal === null) continue;
    const val = String(rawVal);

    if (allowSet.has(key)) {
      env[key] = val;
      continue;
    }

    const upperKey = key.toUpperCase();
    const matchesDenyPattern = denySubstrings.some((pat) => upperKey.includes(pat));
    const matchesSensitiveHeuristic =
      stripSensitive && (SENSITIVE_ENV_KEY_RE.test(key) || findSecrets(val).length > 0);

    if (matchesDenyPattern || matchesSensitiveHeuristic) {
      strippedKeys.push(key);
      continue;
    }

    env[key] = val;
  }

  return { env, strippedKeys };
}

/**
 * Formats a policy evaluation into Claude Code PreToolUse hook JSON output.
 * @param {{ decision: string, reason?: string }} evaluation
 * @returns {{ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: string, permissionDecisionReason: string } }}
 */
export function formatClaudePreToolUseHook(evaluation) {
  let permissionDecision = 'deny';
  if (evaluation?.decision === 'allow') {
    permissionDecision = 'allow';
  } else if (evaluation?.decision === 'require_approval') {
    permissionDecision = 'ask';
  } else if (evaluation?.decision === 'deny') {
    permissionDecision = 'deny';
  }

  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision,
      permissionDecisionReason: String(evaluation?.reason || 'Evaluated by AgentGate policy'),
    },
  };
}
