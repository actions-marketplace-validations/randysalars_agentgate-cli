/**
 * AgentGate canonical SHA-256 MCP tool schema lockfile creator and rug-pull drift verifier.
 * Pure Node.js ESM, zero external dependencies.
 */

import { createHash } from 'node:crypto';
import { redactSecrets, scanToolText } from './rules.js';

function sha256Hex(input) {
  return createHash('sha256').update(String(input), 'utf8').digest('hex');
}

function makeDescriptionPreview(description, maxLen = 120) {
  const clean = redactSecrets(String(description ?? '')).replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, maxLen - 3)}...`;
}

/**
 * Deterministic recursive sorted-key JSON serialization.
 * @param {*} value
 * @returns {string}
 */
export function canonicalize(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean' || t === 'string') return JSON.stringify(value);
  if (t === 'number') {
    if (!Number.isFinite(value)) return 'null';
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (t === 'bigint') {
    throw new TypeError('Cannot canonicalize BigInt value');
  }
  if (t === 'undefined' || t === 'function' || t === 'symbol') {
    return undefined;
  }

  if (typeof value.toJSON === 'function') {
    return canonicalize(value.toJSON());
  }

  if (Array.isArray(value)) {
    const items = value.map((item) => {
      const serialized = canonicalize(item);
      return serialized === undefined ? 'null' : serialized;
    });
    return `[${items.join(',')}]`;
  }

  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const key of keys) {
    const serialized = canonicalize(value[key]);
    if (serialized === undefined) continue;
    pairs.push(`${JSON.stringify(key)}:${serialized}`);
  }
  return `{${pairs.join(',')}}`;
}

/**
 * Normalizes MCP tools/list payloads or arrays into a validated, sorted tools array.
 * Accepts `[...]`, `{ tools: [...] }`, or JSON-RPC `{ result: { tools: [...] } }`.
 * @param {Array|object} toolsInput
 * @returns {Array<{ name: string, description: string, inputSchema: object }>}
 */
export function normalizeToolsList(toolsInput) {
  let rawTools = null;

  if (Array.isArray(toolsInput)) {
    rawTools = toolsInput;
  } else if (toolsInput && typeof toolsInput === 'object') {
    if (Array.isArray(toolsInput.tools)) {
      rawTools = toolsInput.tools;
    } else if (toolsInput.result && typeof toolsInput.result === 'object' && Array.isArray(toolsInput.result.tools)) {
      rawTools = toolsInput.result.tools;
    }
  }

  if (!Array.isArray(rawTools)) {
    throw new Error('Invalid MCP tools input: expected an array, { tools: [...] }, or { result: { tools: [...] } }');
  }

  const seenNames = new Set();
  const normalized = [];

  for (let i = 0; i < rawTools.length; i++) {
    const entry = rawTools[i];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`Invalid tool entry at index ${i}: expected object`);
    }
    if (typeof entry.name !== 'string' || entry.name.trim().length === 0) {
      throw new Error(`Invalid tool entry at index ${i}: missing non-empty "name"`);
    }
    const name = entry.name.trim();
    if (seenNames.has(name)) {
      throw new Error(`Duplicate tool name in MCP tools list: "${name}"`);
    }
    seenNames.add(name);

    const description = typeof entry.description === 'string' ? entry.description : '';
    const schemaCandidate = entry.inputSchema !== undefined ? entry.inputSchema : entry.input_schema;
    if (
      schemaCandidate !== undefined &&
      (schemaCandidate === null || typeof schemaCandidate !== 'object' || Array.isArray(schemaCandidate))
    ) {
      throw new Error(`Invalid inputSchema for tool "${name}": expected object`);
    }
    const inputSchema = schemaCandidate ?? {};

    normalized.push({
      name,
      description,
      inputSchema,
    });
  }

  normalized.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return normalized;
}

/**
 * Computes canonical SHA-256 digests for a single MCP tool definition.
 * @param {{ name: string, description?: string, inputSchema?: object }} tool
 * @returns {{ sha256: string, descriptionHash: string, schemaHash: string }}
 */
export function hashToolDefinition(tool) {
  if (!tool || typeof tool !== 'object' || typeof tool.name !== 'string' || tool.name.trim().length === 0) {
    throw new Error('Invalid tool definition: missing non-empty "name"');
  }

  const normalized = {
    name: tool.name.trim(),
    description: typeof tool.description === 'string' ? tool.description : '',
    inputSchema: tool.inputSchema !== undefined ? tool.inputSchema : (tool.input_schema ?? {}),
  };

  return {
    sha256: sha256Hex(canonicalize(normalized)),
    descriptionHash: sha256Hex(normalized.description),
    schemaHash: sha256Hex(canonicalize(normalized.inputSchema)),
  };
}

/**
 * Creates a deterministic MCP tool lockfile from a tools list.
 * @param {Array|object} toolsInput
 * @param {{ server?: string, createdAt?: string }} [meta]
 * @returns {object}
 */
export function createLockfile(toolsInput, meta = {}) {
  const tools = normalizeToolsList(toolsInput);
  const toolsMap = {};

  for (const tool of tools) {
    const hashes = hashToolDefinition(tool);
    toolsMap[tool.name] = {
      sha256: hashes.sha256,
      descriptionHash: hashes.descriptionHash,
      schemaHash: hashes.schemaHash,
      descriptionPreview: makeDescriptionPreview(tool.description),
    };
  }

  return {
    schemaVersion: 1,
    createdAt: meta.createdAt || new Date().toISOString(),
    server: meta.server || 'default',
    toolCount: tools.length,
    tools: toolsMap,
  };
}

function collectSchemaStrings(node, pathLabel, out) {
  if (typeof node === 'string') {
    out.push({ path: pathLabel, text: node });
    return;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      collectSchemaStrings(node[i], `${pathLabel}[${i}]`, out);
    }
    return;
  }
  if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) {
      collectSchemaStrings(v, `${pathLabel}.${k}`, out);
    }
  }
}

/**
 * Verifies current MCP tool definitions against a saved lockfile and scans for tool poisoning.
 * @param {object} lockfile
 * @param {Array|object} currentToolsInput
 * @returns {object}
 */
export function verifyLockfile(lockfile, currentToolsInput) {
  if (!lockfile || typeof lockfile !== 'object' || !lockfile.tools || typeof lockfile.tools !== 'object') {
    throw new Error('Invalid lockfile: missing "tools" map');
  }

  const currentTools = normalizeToolsList(currentToolsInput);
  const currentByName = new Map(currentTools.map((t) => [t.name, t]));
  const lockedNames = Object.keys(lockfile.tools).sort();
  const lockedSet = new Set(lockedNames);

  const added = [];
  const removed = [];
  const modified = [];
  const poisoningFindings = [];

  for (const tool of currentTools) {
    const hashes = hashToolDefinition(tool);

    if (!lockedSet.has(tool.name)) {
      added.push({
        name: tool.name,
        sha256: hashes.sha256,
        descriptionPreview: makeDescriptionPreview(tool.description),
      });
    } else {
      const locked = lockfile.tools[tool.name];
      if (locked.sha256 !== hashes.sha256) {
        modified.push({
          name: tool.name,
          previousSha256: locked.sha256,
          currentSha256: hashes.sha256,
          descriptionChanged: locked.descriptionHash !== hashes.descriptionHash,
          schemaChanged: locked.schemaHash !== hashes.schemaHash,
        });
      }
    }

    // Scan primary tool description
    poisoningFindings.push(...scanToolText(tool.description, tool.name));

    // Scan nested schema text fields (e.g., parameter descriptions) for hidden poisoning
    const schemaStrings = [];
    collectSchemaStrings(tool.inputSchema, `${tool.name}.inputSchema`, schemaStrings);
    for (const entry of schemaStrings) {
      poisoningFindings.push(...scanToolText(entry.text, entry.path));
    }
  }

  for (const name of lockedNames) {
    if (!currentByName.has(name)) {
      const locked = lockfile.tools[name];
      removed.push({
        name,
        sha256: locked.sha256,
        descriptionPreview: locked.descriptionPreview || '',
      });
    }
  }

  const summary = {
    lockedCount: lockedNames.length,
    currentCount: currentTools.length,
    addedCount: added.length,
    removedCount: removed.length,
    modifiedCount: modified.length,
    poisoningCount: poisoningFindings.length,
  };

  const ok =
    added.length === 0 &&
    removed.length === 0 &&
    modified.length === 0 &&
    poisoningFindings.length === 0;

  return {
    ok,
    added,
    removed,
    modified,
    poisoningFindings,
    summary,
  };
}
