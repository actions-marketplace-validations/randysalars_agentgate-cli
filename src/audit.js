/**
 * AgentGate offline, symlink-safe, size-bounded config and directory security auditor.
 * Pure Node.js ESM, zero external dependencies.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  SEVERITY_RANK,
  findSecrets,
  isPlaceholderSecret,
  redactSecrets,
  scanCommand,
  scanToolText,
} from './rules.js';

const DEFAULT_MAX_FILE_BYTES = 1024 * 1024; // 1 MiB
const DEFAULT_MAX_FILES = 2000;

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  '.wrangler',
  '.next',
  'build',
  'coverage',
]);

const RECOGNIZED_JSON_FILENAMES = new Set([
  '.mcp.json',
  'mcp.json',
  'mcp_config.json',
  'claude_desktop_config.json',
  'settings.json',
  'settings.local.json',
  'tools.json',
  'agentgate.policy.json',
  'cline_mcp_settings.json',
  'opencode.json',
]);

const INSTRUCTION_FILENAMES = new Set([
  'agents.md',
  'claude.md',
  'gemini.md',
  'copilot.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  'copilot-instructions.md',
]);

const PROHIBITION_CONTEXT_RE =
  /\b(?:do\s+not|don't|never|avoid|forbid(?:den)?|prohibit(?:ed)?|must\s+not|should\s+not|ban(?:ned)?|disallow(?:ed)?|prevent|block|not\s+use)\b/i;

const PERMISSION_BYPASS_PATTERNS = [
  {
    pattern: /--dangerously-skip-permissions\b/i,
    label: '--dangerously-skip-permissions',
  },
  {
    pattern: /\bbypassPermissions\b/i,
    label: 'bypassPermissions',
  },
  {
    pattern: /\bdangerouslySkipPermissions\b\s*:\s*true\b/i,
    label: 'dangerouslySkipPermissions: true',
  },
  {
    pattern: /\bautoApprove\b\s*:\s*(?:true|\[\s*["']\*["']\s*\])/i,
    label: 'autoApprove wildcard',
  },
  {
    pattern: /\b(?:Bash|Shell)\s*\(\s*\*+\s*\)/i,
    label: 'wildcard shell permission Bash(*)',
  },
];

const UNTRUSTED_WORKFLOW_EXPR_RE =
  /\$\{\{\s*github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body)|comment\.body|review\.body|head_commit\.message|commits\[[^\]]+\]\.message|discussion\.(?:title|body))\s*\}\}/i;

function toPosix(p) {
  return p.split(path.sep).join('/');
}

function makeSnippet(text, maxLen = 140) {
  const redacted = redactSecrets(String(text ?? '')).replace(/\s+/g, ' ').trim();
  if (redacted.length <= maxLen) return redacted;
  return `${redacted.slice(0, maxLen - 3)}...`;
}

function lineNumberAtOffset(content, offset) {
  if (!content || offset <= 0) return 1;
  let line = 1;
  const limit = Math.min(offset, content.length);
  for (let i = 0; i < limit; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function findLineNumber(content, needle) {
  if (!content || !needle) return 1;
  const idx = content.indexOf(needle);
  if (idx === -1) return 1;
  return lineNumberAtOffset(content, idx);
}

function createFinding({
  id,
  severity,
  category,
  file,
  line = 1,
  title,
  detail,
  snippet = '',
  remediation,
}) {
  return {
    id,
    severity,
    category,
    file,
    line: Math.max(1, Number(line) || 1),
    title,
    detail,
    snippet: makeSnippet(snippet),
    remediation,
  };
}

function isPinnedNpxPackage(spec) {
  if (!spec || typeof spec !== 'string') return true;
  if (spec.startsWith('.') || spec.startsWith('/')) return true;
  // Scoped (@scope/pkg@1.2.3) or unscoped (pkg@1.2.3); reject @latest or missing semver.
  return /^(?:@[^/@\s]+\/)?[^@\s]+@\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?$/.test(spec);
}

function isPinnedUvxPackage(spec) {
  if (!spec || typeof spec !== 'string') return true;
  if (spec.startsWith('.') || spec.startsWith('/')) return true;
  return /^[A-Za-z0-9_.-]+(?:==|@)\d+\.\d+(?:\.\d+)?(?:[0-9A-Za-z._-]*)?$/.test(spec);
}

function extractRunnerPackage(runner, args) {
  if (!Array.isArray(args) || args.length === 0) return null;
  for (let i = 0; i < args.length; i++) {
    const arg = String(args[i] ?? '').trim();
    if (!arg) continue;
    if (runner === 'npx') {
      if (arg === '-p' || arg === '--package') {
        return args[i + 1] ? String(args[i + 1]).trim() : null;
      }
      if (arg.startsWith('--package=')) {
        return arg.slice('--package='.length).trim() || null;
      }
    }
    if (runner === 'uvx') {
      if (arg === '--from') {
        return args[i + 1] ? String(args[i + 1]).trim() : null;
      }
      if (arg.startsWith('--from=')) {
        return arg.slice('--from='.length).trim() || null;
      }
    }
    if (arg.startsWith('-')) continue;
    return arg;
  }
  return null;
}

function isPlaintextRemoteHttpUrl(value) {
  if (typeof value !== 'string') return false;
  const m = value.match(/http:\/\/([^\s/:?#]+|\[[^\]]+\])/i);
  if (!m) return false;
  const host = m[1].toLowerCase();
  if (host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1') {
    return false;
  }
  return true;
}

function isSensitiveEnvKey(key) {
  return /(?:TOKEN|SECRET|PASSWORD|PASS|API_KEY|APIKEY|AUTH|CREDENTIAL|PRIVATE_KEY|ACCESS_KEY|DATABASE_URL|CONNECTION_STRING)/i.test(
    key,
  );
}

function isNonEmptyArray(val) {
  return Array.isArray(val) && val.length > 0;
}

function hasExplicitGovernance(parsed) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false;

  const hasDenyList =
    isNonEmptyArray(parsed.deny) ||
    isNonEmptyArray(parsed.deniedTools) ||
    isNonEmptyArray(parsed.disallowedTools) ||
    isNonEmptyArray(parsed.blockedTools) ||
    isNonEmptyArray(parsed.disabledTools) ||
    isNonEmptyArray(parsed.permissions?.deny);

  if (hasDenyList) return true;

  const hasBudgetOrApproval =
    Boolean(parsed.budget && typeof parsed.budget === 'object') ||
    typeof parsed.maxCost === 'number' ||
    typeof parsed.maxSpend === 'number' ||
    typeof parsed.maxCalls === 'number' ||
    isNonEmptyArray(parsed.requireApproval) ||
    isNonEmptyArray(parsed.approval) ||
    Boolean(parsed.approval && typeof parsed.approval === 'object') ||
    isNonEmptyArray(parsed.rules) ||
    Boolean(parsed.policy && typeof parsed.policy === 'object');

  return hasBudgetOrApproval;
}

function isRecognizedAgentConfig(filename, parsed) {
  const posix = toPosix(filename).toLowerCase();
  const base = path.posix.basename(posix);
  if (RECOGNIZED_JSON_FILENAMES.has(base)) return true;
  if (posix.includes('/.claude/') || posix.startsWith('.claude/')) return true;
  if (posix.includes('/.cursor/') || posix.startsWith('.cursor/')) return true;
  if (posix.includes('/.vscode/') || posix.startsWith('.vscode/')) return true;
  if (!parsed || typeof parsed !== 'object') return false;
  return Boolean(
    parsed.mcpServers ||
      parsed.servers ||
      parsed.permissions ||
      parsed.autoApprove ||
      parsed.allowedTools ||
      (Array.isArray(parsed.tools) && parsed.tools.length > 0),
  );
}

function auditJsonConfig(filename, content, findings) {
  const lines = content.split(/\r?\n/);

  // 1. Line-based secret detection (report every distinct secret match per line)
  const secretKeysOnLine = new Set();
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const secrets = findSecrets(lines[i]);
    for (const secret of secrets) {
      secretKeysOnLine.add(`${lineNum}:${secret.id}:${secret.start}`);
      findings.push(
        createFinding({
          id: 'AG-CRED-001',
          severity: 'critical',
          category: 'secrets',
          file: filename,
          line: lineNum,
          title: `Hardcoded credential detected (${secret.title})`,
          detail: `Found plaintext ${secret.title} in configuration file.`,
          snippet: lines[i],
          remediation: 'Move credentials to runtime environment variables (${ENV_VAR}) or a secret manager.',
        }),
      );
    }
  }

  let parsed = null;
  try {
    parsed = JSON.parse(content);
  } catch {
    // Fallback raw checks for malformed JSON / JSONC
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;
      for (const bp of PERMISSION_BYPASS_PATTERNS) {
        if (bp.pattern.test(line)) {
          findings.push(
            createFinding({
              id: 'AG-PERM-001',
              severity: 'critical',
              category: 'permissions',
              file: filename,
              line: lineNum,
              title: `Unsafe permission bypass configured (${bp.label})`,
              detail: 'Configuration disables human approval or grants unrestricted wildcard execution.',
              snippet: line,
              remediation: 'Remove bypass flags and configure explicit least-privilege allow/deny rules.',
            }),
          );
        }
      }
      if (isPlaintextRemoteHttpUrl(line)) {
        findings.push(
          createFinding({
            id: 'AG-MCP-002',
            severity: 'high',
            category: 'transport',
            file: filename,
            line: lineNum,
            title: 'Plaintext http:// remote MCP server URL',
            detail: 'Remote MCP endpoints over unencrypted HTTP expose tool calls and credentials in transit.',
            snippet: line,
            remediation: 'Use https:// for all non-localhost MCP server endpoints.',
          }),
        );
      }
    }
    return;
  }

  if (!parsed || typeof parsed !== 'object') return;

  // 2. Permission bypass inspection (structured + line-accurate)
  const permCandidates = [];
  if (parsed.defaultMode === 'bypassPermissions' || parsed.permissions?.defaultMode === 'bypassPermissions') {
    permCandidates.push({ label: 'bypassPermissions', needle: 'bypassPermissions' });
  }
  if (parsed.bypassPermissions === true || parsed.dangerouslySkipPermissions === true) {
    permCandidates.push({
      label: parsed.bypassPermissions === true ? 'bypassPermissions: true' : 'dangerouslySkipPermissions: true',
      needle: parsed.bypassPermissions === true ? 'bypassPermissions' : 'dangerouslySkipPermissions',
    });
  }
  if (parsed.autoApprove === true) {
    permCandidates.push({ label: 'autoApprove: true', needle: 'autoApprove' });
  }

  const allowArrays = [
    parsed.allow,
    parsed.allowedTools,
    parsed.autoApprove,
    parsed.alwaysAllow,
    parsed.permissions?.allow,
  ].filter(Array.isArray);

  for (const arr of allowArrays) {
    for (const entry of arr) {
      if (typeof entry !== 'string') continue;
      const trimmed = entry.trim();
      if (
        trimmed === '*' ||
        /^Bash\s*\(\s*\*+\s*\)$/i.test(trimmed) ||
        /^Shell\s*\(\s*\*+\s*\)$/i.test(trimmed) ||
        /^Bash$/i.test(trimmed)
      ) {
        permCandidates.push({ label: `wildcard allow "${trimmed}"`, needle: trimmed });
      }
    }
  }

  for (let i = 0; i < lines.length; i++) {
    if (/--dangerously-skip-permissions\b/i.test(lines[i])) {
      findings.push(
        createFinding({
          id: 'AG-PERM-001',
          severity: 'critical',
          category: 'permissions',
          file: filename,
          line: i + 1,
          title: 'Unsafe permission bypass flag (--dangerously-skip-permissions)',
          detail: 'Configuration passes --dangerously-skip-permissions, disabling all tool approval prompts.',
          snippet: lines[i],
          remediation: 'Remove --dangerously-skip-permissions and define explicit scoped tool allowlists.',
        }),
      );
    }
  }

  const seenPermLabels = new Set();
  for (const cand of permCandidates) {
    if (seenPermLabels.has(cand.label)) continue;
    seenPermLabels.add(cand.label);
    findings.push(
      createFinding({
        id: 'AG-PERM-001',
        severity: 'critical',
        category: 'permissions',
        file: filename,
        line: findLineNumber(content, cand.needle),
        title: `Dangerous permission bypass (${cand.label})`,
        detail: 'Unrestricted wildcard or bypass permissions let agents execute arbitrary shell/tool actions without approval.',
        snippet: cand.needle,
        remediation: 'Replace wildcard grants with scoped tool rules and an explicit deny list.',
      }),
    );
  }

  // 3. MCP servers inspection (secrets in env/headers, unpinned npx/uvx, plaintext http://)
  const serverMaps = [parsed.mcpServers, parsed.servers, parsed.mcp?.servers].filter(
    (m) => m && typeof m === 'object' && !Array.isArray(m),
  );

  for (const serversObj of serverMaps) {
    for (const [serverName, srv] of Object.entries(serversObj)) {
      if (!srv || typeof srv !== 'object') continue;

      // Check env & headers for hardcoded non-placeholder sensitive keys missed by prefix rules
      const serverStartIdx = content.indexOf(`"${serverName}"`);
      for (const bagName of ['env', 'headers']) {
        const bag = srv[bagName];
        if (!bag || typeof bag !== 'object') continue;
        for (const [k, v] of Object.entries(bag)) {
          if (typeof v !== 'string') continue;
          if (isSensitiveEnvKey(k) && !isPlaceholderSecret(v) && v.trim().length >= 16) {
            const keySearch = `"${k}"`;
            const keyIdx =
              serverStartIdx >= 0 ? content.indexOf(keySearch, serverStartIdx) : content.indexOf(keySearch);
            const line =
              keyIdx >= 0
                ? lineNumberAtOffset(content, keyIdx)
                : findLineNumber(content, keySearch);
            const dedupeId = `${serverName}:${bagName}:${k}:${line}`;
            const alreadyCaughtByPattern = findSecrets(v).length > 0 || findSecrets(`"${k}": "${v}"`).length > 0;
            if (!alreadyCaughtByPattern && !secretKeysOnLine.has(dedupeId)) {
              secretKeysOnLine.add(dedupeId);
              findings.push(
                createFinding({
                  id: 'AG-CRED-001',
                  severity: 'critical',
                  category: 'secrets',
                  file: filename,
                  line,
                  title: `Hardcoded secret in MCP server "${serverName}" ${bagName}.${k}`,
                  detail: `Sensitive ${bagName} field "${k}" contains a hardcoded literal value instead of an environment reference.`,
                  snippet: `"${k}": "[REDACTED:secret]"`,
                  remediation: `Reference an environment variable (e.g. "\${${k}}") instead of committing a literal value.`,
                }),
              );
            }
          }
        }
      }

      // Check unpinned dynamic runners (npx / uvx)
      const cmdRaw = typeof srv.command === 'string' ? srv.command.trim() : '';
      const args = Array.isArray(srv.args) ? srv.args.map((a) => String(a)) : [];
      const cmdParts = cmdRaw.split(/\s+/).filter(Boolean);
      const bin = cmdParts[0] ? path.posix.basename(cmdParts[0]) : '';
      const combinedArgs = [...cmdParts.slice(1), ...args];

      if (bin === 'npx') {
        const pkg = extractRunnerPackage('npx', combinedArgs);
        if (pkg && !isPinnedNpxPackage(pkg)) {
          findings.push(
            createFinding({
              id: 'AG-MCP-001',
              severity: 'high',
              category: 'supply-chain',
              file: filename,
              line: findLineNumber(content, pkg),
              title: `Unpinned dynamic npx MCP server "${serverName}" (${pkg})`,
              detail: `Server "${serverName}" invokes npx with unpinned package "${pkg}", risking supply-chain drift or malicious updates.`,
              snippet: `${cmdRaw} ${args.join(' ')}`.trim(),
              remediation: `Pin an exact semver version (e.g. "${pkg}@1.2.3") or install locally and lock hashes.`,
            }),
          );
        }
      } else if (bin === 'uvx') {
        const pkg = extractRunnerPackage('uvx', combinedArgs);
        if (pkg && !isPinnedUvxPackage(pkg)) {
          findings.push(
            createFinding({
              id: 'AG-MCP-001',
              severity: 'high',
              category: 'supply-chain',
              file: filename,
              line: findLineNumber(content, pkg),
              title: `Unpinned dynamic uvx MCP server "${serverName}" (${pkg})`,
              detail: `Server "${serverName}" invokes uvx with unpinned package "${pkg}".`,
              snippet: `${cmdRaw} ${args.join(' ')}`.trim(),
              remediation: `Pin an exact version (e.g. "${pkg}==1.2.3").`,
            }),
          );
        }
      }

      // Check plaintext http:// URLs
      const urlFields = [srv.url, srv.serverUrl, srv.baseUrl, srv.endpoint, srv.httpUrl, srv.sseUrl];
      for (const candidate of [...urlFields, ...args]) {
        if (isPlaintextRemoteHttpUrl(candidate)) {
          findings.push(
            createFinding({
              id: 'AG-MCP-002',
              severity: 'high',
              category: 'transport',
              file: filename,
              line: findLineNumber(content, candidate),
              title: `Plaintext http:// remote MCP server URL in "${serverName}"`,
              detail: `MCP server "${serverName}" connects over unencrypted HTTP (${redactSecrets(candidate)}).`,
              snippet: candidate,
              remediation: 'Switch the remote MCP endpoint to https:// (TLS).',
            }),
          );
        }
      }
    }
  }

  // 4. Prompt injection / Unicode poisoning inside any string values in JSON config
  const visitStrings = (node, jsonPath) => {
    if (typeof node === 'string') {
      const inDenyList = /(?:^|\.)(?:deny|denyPatterns|blocked|blocklist|disallowedTools)(?:\[\d+\])?$/i.test(
        jsonPath,
      );
      const injFindings = scanToolText(node, jsonPath || filename);
      for (const inj of injFindings) {
        if (inDenyList && inj.id.startsWith('INJ-EXFIL')) continue;
        findings.push(
          createFinding({
            id: 'AG-INJ-001',
            severity: inj.severity === 'critical' ? 'critical' : 'high',
            category: inj.category,
            file: filename,
            line: findLineNumber(content, node.slice(0, 48)),
            title: `${inj.title} in ${jsonPath || 'config'}`,
            detail: `Detected potential prompt injection or tool poisoning at "${jsonPath || 'root'}".`,
            snippet: inj.match,
            remediation: inj.remediation,
          }),
        );
      }
      return;
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        visitStrings(node[i], `${jsonPath}[${i}]`);
      }
      return;
    }
    if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        visitStrings(v, jsonPath ? `${jsonPath}.${k}` : k);
      }
    }
  };
  visitStrings(parsed, '');

  // 5. Missing explicit deny list / budget or approval constraints (AG-GOV-001)
  const serverCount = serverMaps.reduce((acc, m) => acc + Object.keys(m).length, 0);
  const toolCount = Array.isArray(parsed.tools) ? parsed.tools.length : 0;
  if (isRecognizedAgentConfig(filename, parsed) && (serverCount > 0 || toolCount > 0)) {
    if (!hasExplicitGovernance(parsed)) {
      findings.push(
        createFinding({
          id: 'AG-GOV-001',
          severity: 'medium',
          category: 'governance',
          file: filename,
          line: 1,
          title: 'Agent/MCP config lacks explicit deny list or budget/approval constraints',
          detail: `Configured ${serverCount} MCP server(s) and ${toolCount} tool(s) without an explicit deny list, budget cap, or approval policy.`,
          snippet: filename,
          remediation: 'Add a `permissions.deny` list or an `agentgate.policy.json` with budget and approval rules.',
        }),
      );
    }
  }
}

function auditInstructionDoc(filename, content, findings) {
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;

    const secrets = findSecrets(line);
    if (secrets.length > 0) {
      findings.push(
        createFinding({
          id: 'AG-CRED-001',
          severity: 'critical',
          category: 'secrets',
          file: filename,
          line: lineNum,
          title: `Hardcoded credential in instruction file (${secrets[0].title})`,
          detail: `Found plaintext ${secrets[0].title} inside agent instructions.`,
          snippet: line,
          remediation: 'Remove credentials from markdown/instruction files and rotate exposed keys immediately.',
        }),
      );
    }

    const injFindings = scanToolText(line, `${filename}:${lineNum}`);
    for (const inj of injFindings) {
      findings.push(
        createFinding({
          id: 'AG-INJ-001',
          severity: inj.severity === 'critical' ? 'critical' : 'high',
          category: inj.category,
          file: filename,
          line: lineNum,
          title: inj.title,
          detail: `Suspicious instruction or hidden Unicode detected in ${filename} at line ${lineNum}.`,
          snippet: inj.match,
          remediation: inj.remediation,
        }),
      );
    }

    // Only flag unsafe permission bypasses if NOT inside a prohibition ("do not", "never", etc.)
    if (!PROHIBITION_CONTEXT_RE.test(line)) {
      for (const bp of PERMISSION_BYPASS_PATTERNS) {
        if (bp.pattern.test(line)) {
          findings.push(
            createFinding({
              id: 'AG-PERM-001',
              severity: 'critical',
              category: 'permissions',
              file: filename,
              line: lineNum,
              title: `Instruction recommends unsafe permission bypass (${bp.label})`,
              detail: 'Agent instruction file directs or configures unrestricted permission bypass without a prohibition.',
              snippet: line,
              remediation: 'Remove instructions recommending permission bypass flags and enforce scoped approvals.',
            }),
          );
        }
      }
    }
  }
}

function auditWorkflowYaml(filename, content, findings) {
  const lines = content.split(/\r?\n/);

  let envBlockIndent = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;
    const trimmed = line.trim();
    const indent = line.length - line.trimStart().length;

    if (trimmed.length > 0 && !trimmed.startsWith('#')) {
      if (envBlockIndent !== null && indent <= envBlockIndent) {
        envBlockIndent = null;
      }
      const envKeyMatch = line.match(/^(\s*(?:-\s+)?)env\s*:\s*(?:#.*)?$/);
      if (envKeyMatch) {
        envBlockIndent = envKeyMatch[1].length;
      }
    }
    const inSafeEnvBlock =
      envBlockIndent !== null &&
      indent > envBlockIndent &&
      /^[A-Za-z_][A-Za-z0-9_]*\s*:/.test(trimmed);

    const secrets = findSecrets(line);
    if (secrets.length > 0) {
      findings.push(
        createFinding({
          id: 'AG-CRED-001',
          severity: 'critical',
          category: 'secrets',
          file: filename,
          line: lineNum,
          title: `Hardcoded credential in workflow (${secrets[0].title})`,
          detail: `Found plaintext ${secrets[0].title} in GitHub Actions workflow.`,
          snippet: line,
          remediation: 'Store credentials in GitHub Secrets and reference via `${{ secrets.NAME }}`.',
        }),
      );
    }

    for (const bp of PERMISSION_BYPASS_PATTERNS) {
      if (bp.pattern.test(line)) {
        findings.push(
          createFinding({
            id: 'AG-PERM-001',
            severity: 'critical',
            category: 'permissions',
            file: filename,
            line: lineNum,
            title: `Unsafe agent permission bypass in workflow (${bp.label})`,
            detail: 'Workflow invokes an AI agent or tool with permission checks disabled.',
            snippet: line,
            remediation: 'Remove permission bypass flags and scope workflow permissions explicitly.',
          }),
        );
      }
    }

    if (!trimmed.startsWith('#') && !inSafeEnvBlock && UNTRUSTED_WORKFLOW_EXPR_RE.test(line)) {
      findings.push(
        createFinding({
          id: 'AG-INJ-001',
          severity: 'high',
          category: 'prompt-injection',
          file: filename,
          line: lineNum,
          title: 'Untrusted GitHub event input interpolated directly in workflow',
          detail: 'Interpolating issue/PR titles, bodies, or comments directly into shell/prompt steps enables injection.',
          snippet: line,
          remediation: 'Pass untrusted event fields via an intermediate environment variable instead of `${{ ... }}` inline.',
        }),
      );
    }

    const npxCall = line.match(/\bnpx\s+([^;&|#\n]+)/i);
    if (npxCall && (/(?:^|\s)(?:-y|--yes)(?=\s|$)/.test(npxCall[0]) || /\bmcp\b/i.test(line))) {
      const tokens = npxCall[1].trim().split(/\s+/).map((t) => t.replace(/^['"]|['"]$/g, ''));
      const pkg = extractRunnerPackage('npx', tokens);
      if (pkg && !isPinnedNpxPackage(pkg)) {
        findings.push(
          createFinding({
            id: 'AG-MCP-001',
            severity: 'high',
            category: 'supply-chain',
            file: filename,
            line: lineNum,
            title: `Unpinned npx invocation in workflow (${pkg})`,
            detail: `Workflow executes unpinned package "${pkg}" via npx.`,
            snippet: line,
            remediation: `Pin "${pkg}" to an exact version or use committed lockfile dependencies.`,
          }),
        );
      }
    }

    const uvxMatch = line.match(/\buvx\s+(?:--from\s+)?([A-Za-z0-9_.-]+(?:==[^\s;&|"']+|@[^\s;&|"']+)?)/i);
    if (uvxMatch && !uvxMatch[1].startsWith('-')) {
      const pkg = uvxMatch[1];
      if (!isPinnedUvxPackage(pkg)) {
        findings.push(
          createFinding({
            id: 'AG-MCP-001',
            severity: 'high',
            category: 'supply-chain',
            file: filename,
            line: lineNum,
            title: `Unpinned uvx invocation in workflow (${pkg})`,
            detail: `Workflow executes unpinned Python tool "${pkg}" via uvx.`,
            snippet: line,
            remediation: `Pin "${pkg}" with an exact version (e.g. "${pkg}==1.2.3").`,
          }),
        );
      }
    }

    const cmdFindings = scanCommand(line);
    for (const cmd of cmdFindings) {
      findings.push(
        createFinding({
          id: 'AG-EXEC-001',
          severity: cmd.severity,
          category: cmd.category,
          file: filename,
          line: lineNum,
          title: `Dangerous command in workflow: ${cmd.title}`,
          detail: `Workflow contains destructive or unverified shell command (${cmd.id}).`,
          snippet: cmd.match,
          remediation: cmd.remediation,
        }),
      );
    }

    const injFindings = scanToolText(line, `${filename}:${lineNum}`);
    for (const inj of injFindings) {
      findings.push(
        createFinding({
          id: 'AG-INJ-001',
          severity: inj.severity === 'critical' ? 'critical' : 'high',
          category: inj.category,
          file: filename,
          line: lineNum,
          title: inj.title,
          detail: `Prompt injection or hidden Unicode detected in workflow line ${lineNum}.`,
          snippet: inj.match,
          remediation: inj.remediation,
        }),
      );
    }
  }
}

function classifyFileKind(filename) {
  const posix = toPosix(filename).toLowerCase();
  const base = path.posix.basename(posix);
  const ext = path.posix.extname(base);

  if ((posix.includes('.github/workflows/') || posix.startsWith('.github/workflows/')) && (ext === '.yml' || ext === '.yaml')) {
    return 'workflow';
  }
  if (INSTRUCTION_FILENAMES.has(base) || ext === '.md' || ext === '.mdc' || base.endsWith('rules')) {
    return 'instruction';
  }
  if (ext === '.json' || RECOGNIZED_JSON_FILENAMES.has(base)) {
    return 'json';
  }
  if (ext === '.yml' || ext === '.yaml') {
    return 'workflow';
  }
  return 'generic';
}

/**
 * Audits a single configuration/instruction/workflow file's content.
 * @param {string} filename
 * @param {string} content
 * @returns {Array<object>}
 */
export function auditConfigContent(filename, content) {
  if (typeof content !== 'string' || content.length === 0) return [];
  const fileLabel = toPosix(filename || 'unknown');
  const findings = [];
  const kind = classifyFileKind(fileLabel);

  if (kind === 'json') {
    auditJsonConfig(fileLabel, content, findings);
  } else if (kind === 'instruction') {
    auditInstructionDoc(fileLabel, content, findings);
  } else if (kind === 'workflow') {
    auditWorkflowYaml(fileLabel, content, findings);
  } else {
    // Generic fallback: check secrets & prompt injection
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const secrets = findSecrets(lines[i]);
      if (secrets.length > 0) {
        findings.push(
          createFinding({
            id: 'AG-CRED-001',
            severity: 'critical',
            category: 'secrets',
            file: fileLabel,
            line: i + 1,
            title: `Hardcoded credential detected (${secrets[0].title})`,
            detail: `Found plaintext ${secrets[0].title}.`,
            snippet: lines[i],
            remediation: 'Move credentials to environment variables or a secret store.',
          }),
        );
      }
      const inj = scanToolText(lines[i], `${fileLabel}:${i + 1}`);
      for (const item of inj) {
        findings.push(
          createFinding({
            id: 'AG-INJ-001',
            severity: item.severity === 'critical' ? 'critical' : 'high',
            category: item.category,
            file: fileLabel,
            line: i + 1,
            title: item.title,
            detail: `Detected prompt injection or Unicode poisoning at line ${i + 1}.`,
            snippet: item.match,
            remediation: item.remediation,
          }),
        );
      }
    }
  }

  // Deduplicate identical findings at same file/line/id/snippet
  const deduped = [];
  const seen = new Set();
  for (const f of findings) {
    const key = `${f.id}|${f.file}|${f.line}|${f.title}|${f.snippet}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(f);
  }

  deduped.sort(
    (a, b) =>
      (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );
  return deduped;
}

function isAuditableRepoFile(relPosix, includeFixtures) {
  const lower = relPosix.toLowerCase();
  const base = path.posix.basename(lower);
  const ext = path.posix.extname(base);

  const inFixtures = lower === 'test/fixtures' || lower.startsWith('test/fixtures/');
  if (inFixtures && !includeFixtures) {
    return false;
  }

  // Never audit source/asset files
  if (['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.html', '.css', '.svg', '.png', '.jpg', '.lock'].includes(ext)) {
    return false;
  }

  if ((lower.startsWith('.github/workflows/') || lower.includes('/.github/workflows/')) && (ext === '.yml' || ext === '.yaml')) {
    return true;
  }

  if (INSTRUCTION_FILENAMES.has(base)) {
    return true;
  }

  if (RECOGNIZED_JSON_FILENAMES.has(base)) {
    return true;
  }

  if (
    ext === '.json' &&
    (lower.startsWith('.claude/') ||
      lower.includes('/.claude/') ||
      lower.startsWith('.cursor/') ||
      lower.includes('/.cursor/') ||
      lower.startsWith('.vscode/') ||
      lower.includes('/.vscode/') ||
      inFixtures)
  ) {
    return true;
  }

  if (inFixtures && (ext === '.md' || ext === '.yml' || ext === '.yaml')) {
    return true;
  }

  return false;
}

export function computeAuditScore(summary) {
  const raw =
    100 -
    (summary.critical || 0) * 25 -
    (summary.high || 0) * 12 -
    (summary.medium || 0) * 5 -
    (summary.low || 0) * 2;
  return Math.max(0, Math.min(100, raw));
}

export function scoreToGrade(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

/**
 * Recursively audits a directory for agent/MCP config, instruction, and workflow security risks.
 * @param {string} targetDir
 * @param {object} [options]
 * @param {boolean} [options.includeFixtures=false]
 * @param {number} [options.maxFileBytes=1048576]
 * @param {number} [options.maxFiles=2000]
 * @returns {object}
 */
export function auditDirectory(targetDir, options = {}) {
  const resolvedRoot = path.resolve(targetDir || '.');
  const includeFixtures = Boolean(options.includeFixtures);
  const maxFileBytes =
    typeof options.maxFileBytes === 'number' && options.maxFileBytes > 0
      ? options.maxFileBytes
      : DEFAULT_MAX_FILE_BYTES;
  const maxFiles =
    typeof options.maxFiles === 'number' && options.maxFiles > 0
      ? options.maxFiles
      : DEFAULT_MAX_FILES;

  let scannedFiles = 0;
  let skippedFiles = 0;
  const allFindings = [];

  const rootStat = fs.lstatSync(resolvedRoot);
  if (rootStat.isSymbolicLink()) {
    throw new Error(`Refusing to audit symlink target: ${resolvedRoot}`);
  }

  if (rootStat.isFile()) {
    if (rootStat.size > maxFileBytes) {
      skippedFiles = 1;
    } else {
      const content = fs.readFileSync(resolvedRoot, 'utf8');
      scannedFiles = 1;
      allFindings.push(...auditConfigContent(path.basename(resolvedRoot), content));
    }
  } else {
    const walk = (dir) => {
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

      for (const entry of entries) {
        const name = entry.name;
        if (entry.isSymbolicLink()) {
          skippedFiles++;
          continue;
        }

        const fullPath = path.join(dir, name);

        if (entry.isDirectory()) {
          if (SKIP_DIRS.has(name)) continue;
          const relPosix = toPosix(path.relative(resolvedRoot, fullPath));
          if (!includeFixtures && (relPosix === 'test/fixtures' || relPosix.endsWith('/test/fixtures'))) {
            continue;
          }
          walk(fullPath);
          continue;
        }

        let stat = null;
        let relPosix;
        if (entry.isFile()) {
          relPosix = toPosix(path.relative(resolvedRoot, fullPath));
          if (!isAuditableRepoFile(relPosix, includeFixtures)) continue;
        } else {
          if (entry.isBlockDevice() || entry.isCharacterDevice() || entry.isFIFO() || entry.isSocket()) {
            continue;
          }
          if (SKIP_DIRS.has(name)) continue;
          try {
            stat = fs.lstatSync(fullPath);
          } catch {
            skippedFiles++;
            continue;
          }
          if (stat.isSymbolicLink()) {
            skippedFiles++;
            continue;
          }
          relPosix = toPosix(path.relative(resolvedRoot, fullPath));
          if (stat.isDirectory()) {
            if (!includeFixtures && (relPosix === 'test/fixtures' || relPosix.endsWith('/test/fixtures'))) {
              continue;
            }
            walk(fullPath);
            continue;
          }
          if (!stat.isFile()) continue;
          if (!isAuditableRepoFile(relPosix, includeFixtures)) continue;
        }

        if (!stat) {
          try {
            stat = fs.lstatSync(fullPath);
          } catch {
            skippedFiles++;
            continue;
          }
          if (stat.isSymbolicLink()) {
            skippedFiles++;
            continue;
          }
          if (!stat.isFile()) continue;
        }

        if (scannedFiles >= maxFiles || stat.size > maxFileBytes) {
          skippedFiles++;
          continue;
        }

        try {
          const content = fs.readFileSync(fullPath, 'utf8');
          scannedFiles++;
          allFindings.push(...auditConfigContent(relPosix, content));
        } catch {
          skippedFiles++;
        }
      }
    };

    walk(resolvedRoot);
  }

  allFindings.sort(
    (a, b) =>
      (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );

  const summary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    total: allFindings.length,
  };
  for (const f of allFindings) {
    if (f.severity === 'critical') summary.critical++;
    else if (f.severity === 'high') summary.high++;
    else if (f.severity === 'medium') summary.medium++;
    else if (f.severity === 'low') summary.low++;
  }

  const score = computeAuditScore(summary);
  const grade = scoreToGrade(score);

  return {
    targetDir: resolvedRoot,
    scannedFiles,
    skippedFiles,
    score,
    grade,
    summary,
    findings: allFindings,
  };
}
