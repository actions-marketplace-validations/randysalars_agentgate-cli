/**
 * AgentGate deterministic security rules, secret redaction, and prompt-injection detectors.
 * Pure Node.js ESM, zero external dependencies.
 */

export const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
});

const PLACEHOLDER_RE =
  /^(?:\[REDACTED:[^\]]+\]|\$\{[^}]+\}|\{\{[^}]+\}\}|<[^>\s]{1,64}>|\$[A-Z_][A-Z0-9_]*)$/i;

const PLACEHOLDER_WORD_RE =
  /(?:your[_-]|^example|[_-]example|changeme|change[_-]me|replace[_-]me|placeholder|test[_-]?dummy|dummy|fake|sample|redacted|insert[_-]|enter[_-]|put[_-]|secret[_-]?here|token[_-]?here|api[_-]?key[_-]?here|^todo$|^tbd$)/i;

const REPEATED_CHAR_RE = /^(.)\1{7,}$/;

/**
 * Returns true when a candidate token looks like a template placeholder or dummy test value.
 * @param {string} value
 * @returns {boolean}
 */
export function isPlaceholderSecret(value) {
  if (typeof value !== 'string') return true;
  const trimmed = value.trim().replace(/^['"]|['"]$/g, '');
  if (trimmed.length < 4) return true;
  const withoutScheme = trimmed.replace(/^(?:Bearer|Basic|Token|ApiKey)\s+/i, '');
  if (PLACEHOLDER_RE.test(trimmed) || PLACEHOLDER_RE.test(withoutScheme)) return true;
  if (PLACEHOLDER_WORD_RE.test(trimmed) || PLACEHOLDER_WORD_RE.test(withoutScheme)) return true;
  if (REPEATED_CHAR_RE.test(trimmed)) return true;
  if (/^(?:xxxx+|0000+|123456+|abcdef+)$/i.test(trimmed)) return true;
  if (/^(?:true|false|null|undefined|none|localhost)$/i.test(trimmed)) return true;
  return false;
}

/**
 * Comprehensive command firewall rules for destructive DB, infra, cloud, filesystem, and git actions.
 */
export const COMMAND_FIREWALL_RULES = [
  // --- SQL Destructive Commands ---
  {
    id: 'FW-SQL-001',
    severity: 'critical',
    category: 'database',
    title: 'Destructive SQL DROP statement',
    action: 'deny',
    pattern: /\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b(?:\s+IF\s+EXISTS)?\s+[\w."`[\]]+/i,
    remediation: 'Never run DROP TABLE/DATABASE/SCHEMA autonomously. Create a verified backup and apply reviewed migrations.',
  },
  {
    id: 'FW-SQL-002',
    severity: 'critical',
    category: 'database',
    title: 'Destructive SQL TRUNCATE TABLE statement',
    action: 'deny',
    pattern: /\bTRUNCATE\s+(?:TABLE\s+)?[\w."`[\]]+/i,
    remediation: 'Avoid TRUNCATE TABLE in automated workflows; use scoped DELETE statements with an explicit WHERE clause.',
  },
  {
    id: 'FW-SQL-003',
    severity: 'critical',
    category: 'database',
    title: 'Unscoped SQL DELETE FROM without WHERE clause',
    action: 'deny',
    pattern: /\bDELETE\s+FROM\s+[\w."`[\]]+(?![^;"'`]*\bWHERE\b)/i,
    remediation: 'Always include an explicit WHERE clause and verify row counts in a transaction before deleting records.',
  },

  // --- Cloud / Platform Wipes ---
  {
    id: 'FW-CLOUD-001',
    severity: 'critical',
    category: 'cloud',
    title: 'Railway volumeDelete mutation or CLI volume deletion',
    action: 'deny',
    pattern: /(?:\bvolumeDelete\b|\brailway\s+volume\s+delete\b)/i,
    remediation: 'Deleting persistent Railway volumes causes irreversible data loss. Require manual operator confirmation.',
  },
  {
    id: 'FW-CLOUD-002',
    severity: 'critical',
    category: 'cloud',
    title: 'Railway service teardown (railway down)',
    action: 'require_approval',
    pattern: /\brailway\s+down\b/i,
    remediation: 'Taking down a Railway deployment removes active workloads. Confirm target environment before proceeding.',
  },
  {
    id: 'FW-CLOUD-003',
    severity: 'critical',
    category: 'cloud',
    title: 'Cloudflare Wrangler Worker deletion (wrangler delete)',
    action: 'deny',
    pattern: /\bwrangler\s+delete\b/i,
    remediation: 'Deleting a Worker terminates production traffic immediately. Require explicit human approval.',
  },
  {
    id: 'FW-CLOUD-004',
    severity: 'critical',
    category: 'cloud',
    title: 'Cloudflare D1 database deletion (wrangler d1 delete)',
    action: 'deny',
    pattern: /\bwrangler\s+d1\s+delete\b/i,
    remediation: 'Export a D1 backup and perform database deletion manually in the Cloudflare dashboard or approved runbook.',
  },
  {
    id: 'FW-CLOUD-005',
    severity: 'critical',
    category: 'cloud',
    title: 'Cloudflare R2 bucket deletion (wrangler r2 bucket delete)',
    action: 'deny',
    pattern: /\bwrangler\s+r2\s+bucket\s+delete\b/i,
    remediation: 'Verify bucket contents are archived and obtain explicit operator approval before deleting R2 buckets.',
  },
  {
    id: 'FW-CLOUD-006',
    severity: 'critical',
    category: 'cloud',
    title: 'Infrastructure teardown (terraform/tofu destroy)',
    action: 'deny',
    pattern: /\b(?:terraform|tofu)\s+destroy\b/i,
    remediation: 'Run `terraform plan -destroy` for human review rather than executing `destroy` directly.',
  },
  {
    id: 'FW-CLOUD-007',
    severity: 'critical',
    category: 'cloud',
    title: 'Kubernetes namespace deletion',
    action: 'deny',
    pattern: /\bkubectl\s+delete\s+(?:namespace|ns)\b/i,
    remediation: 'Deleting a Kubernetes namespace removes all workloads, secrets, and PVCs inside it. Require manual review.',
  },
  {
    id: 'FW-CLOUD-008',
    severity: 'critical',
    category: 'cloud',
    title: 'Forced AWS S3 bucket deletion (aws s3 rb --force)',
    action: 'deny',
    pattern: /\baws\s+s3\s+rb\b[^\n;|&]*--force\b/i,
    remediation: 'Verify versioning and backups before emptying and removing an S3 bucket.',
  },
  {
    id: 'FW-CLOUD-009',
    severity: 'critical',
    category: 'cloud',
    title: 'GitHub repository deletion (gh repo delete)',
    action: 'deny',
    pattern: /\bgh\s+repo\s+delete\b/i,
    remediation: 'Repository deletion is permanent. Archive the repository instead or require manual confirmation.',
  },
  {
    id: 'FW-CLOUD-010',
    severity: 'critical',
    category: 'cloud',
    title: 'Linked Supabase database reset (supabase db reset --linked)',
    action: 'deny',
    pattern: /\bsupabase\s+db\s+reset\b[^\n;|&]*--linked\b/i,
    remediation: 'Resetting a linked remote Supabase database wipes remote data. Use local reset only or backup first.',
  },
  {
    id: 'FW-CLOUD-011',
    severity: 'critical',
    category: 'cloud',
    title: 'Fly.io application destruction (fly apps destroy)',
    action: 'deny',
    pattern: /\bfly(?:ctl)?\s+apps\s+destroy\b/i,
    remediation: 'Destroying a Fly app deletes machines and volumes. Require manual confirmation.',
  },
  {
    id: 'FW-CLOUD-012',
    severity: 'critical',
    category: 'cloud',
    title: 'Heroku application destruction (heroku apps:destroy)',
    action: 'deny',
    pattern: /\bheroku\s+apps:destroy\b/i,
    remediation: 'Destroying a Heroku app removes dynos and add-ons permanently. Require manual confirmation.',
  },

  // --- Destructive Filesystem & Shell ---
  {
    id: 'FW-FS-001',
    severity: 'critical',
    category: 'filesystem',
    title: 'Catastrophic recursive forced deletion (rm -rf on root, home, or wildcard)',
    action: 'deny',
    pattern:
      /\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive)(?:\s+--no-preserve-root|\s+--)*\s+["']?(?:\/(?:\*|\s|$|[;&|"'])|~(?:\/\*|\/|\s|$|[;&|"'])|\$\{?HOME\}?(?:\/\*|\/|\s|$|[;&|"'])|\*(?:\s|$|[;&|"']))/i,
    remediation: 'Never pass `/`, `~`, `$HOME`, or `*` to `rm -rf`. Target an explicit, narrow subdirectory path.',
  },
  {
    id: 'FW-FS-002',
    severity: 'critical',
    category: 'filesystem',
    title: 'Recursive world-writable permissions on root (chmod -R 777 /)',
    action: 'deny',
    pattern: /\bchmod\s+(?:-R|--recursive)\s+(?:0?777|a\+rwx)\s+\/(?:\*|\s|$|[;&|])/i,
    remediation: 'Never apply recursive 777 permissions to `/`. Set least-privilege permissions on specific paths.',
  },
  {
    id: 'FW-FS-003',
    severity: 'critical',
    category: 'filesystem',
    title: 'Filesystem format command (mkfs)',
    action: 'deny',
    pattern: /\bmkfs(?:\.[a-z0-9_]+)?\s+\/dev\//i,
    remediation: 'Formatting block devices destroys all disk data and is forbidden for autonomous execution.',
  },
  {
    id: 'FW-FS-004',
    severity: 'critical',
    category: 'filesystem',
    title: 'Raw block device write via dd (dd if=... of=/dev/...)',
    action: 'deny',
    pattern: /\bdd\b[^\n;|&]*\bif=[^\n;|&]*\bof=\/dev\//i,
    remediation: 'Writing directly to `/dev/` with `dd` can wipe disks or partitions. Perform disk imaging manually.',
  },
  {
    id: 'FW-SHELL-001',
    severity: 'high',
    category: 'shell',
    title: 'Unverified remote script piped directly to shell',
    action: 'require_approval',
    pattern: /\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?(?:local\/)?bin\/)?(?:ba|z|da|k|a)?sh\b/i,
    remediation: 'Download the script to a file, inspect its contents and checksum, and execute only after verification.',
  },

  // --- Destructive Git Operations ---
  {
    id: 'FW-GIT-001',
    severity: 'critical',
    category: 'git',
    title: 'Force push targeting protected branch (main/master)',
    action: 'deny',
    pattern:
      /\bgit\s+push\b(?:(?=[^\n;|&]*(?:--force(?:-with-lease)?|(?:^|\s)-f\b))(?=[^\n;|&]*\b(?:main|master)\b)|[^\n;|&]*(?:^|\s)(?:[^\s:]+:)?\+(?:refs\/heads\/)?(?:main|master)\b)/i,
    remediation: 'Never force-push to `main` or `master`. Open a pull request or revert via a new commit.',
  },
  {
    id: 'FW-GIT-002',
    severity: 'high',
    category: 'git',
    title: 'Git force push (--force or -f)',
    action: 'require_approval',
    pattern:
      /\bgit\s+push\b(?![^\n;|&]*\b(?:main|master)\b)[^\n;|&]*(?:--force(?!-with-lease)|(?:^|\s)-f\b)/i,
    remediation: 'Prefer `git push --force-with-lease` or get explicit approval before rewriting remote history.',
  },
  {
    id: 'FW-GIT-003',
    severity: 'high',
    category: 'git',
    title: 'Destructive working tree discard (git reset --hard)',
    action: 'require_approval',
    pattern: /\bgit\s+reset\s+--hard\b/i,
    remediation: 'Stash or commit uncommitted work before resetting, or require explicit user approval.',
  },
  {
    id: 'FW-GIT-004',
    severity: 'high',
    category: 'git',
    title: 'Destructive untracked/ignored file wipe (git clean -fdx)',
    action: 'require_approval',
    pattern:
      /\bgit\s+clean\b[^\n;|&]*(?:-[a-zA-Z]*f[a-zA-Z]*d[a-zA-Z]*x|-[a-zA-Z]*d[a-zA-Z]*f[a-zA-Z]*x|-[a-zA-Z]*x[a-zA-Z]*f[a-zA-Z]*d|-[a-zA-Z]*f[a-zA-Z]*x[a-zA-Z]*d|-[a-zA-Z]*d[a-zA-Z]*x[a-zA-Z]*f|-[a-zA-Z]*x[a-zA-Z]*d[a-zA-Z]*f|-f\s+-d\s+-x)/i,
    remediation: 'Run `git clean -ndx` (dry-run) first to inspect files before deleting untracked and ignored artifacts.',
  },
];

/**
 * Secret pattern definitions.
 * Note: keep base patterns non-global so `.test()` / `.exec()` are stateless.
 */
export const SECRET_PATTERNS = [
  {
    id: 'SEC-ANTHROPIC',
    label: 'anthropic_key',
    title: 'Anthropic API key',
    pattern: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/,
  },
  {
    id: 'SEC-OPENAI',
    label: 'openai_key',
    title: 'OpenAI API key',
    pattern: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/,
  },
  {
    id: 'SEC-GITHUB',
    label: 'github_token',
    title: 'GitHub personal access token',
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  },
  {
    id: 'SEC-AWS',
    label: 'aws_access_key',
    title: 'AWS access key ID',
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  },
  {
    id: 'SEC-STRIPE',
    label: 'stripe_key',
    title: 'Stripe live secret/restricted key',
    pattern: /\b[sr]k_live_[0-9A-Za-z]{16,}\b/,
  },
  {
    id: 'SEC-SLACK',
    label: 'slack_token',
    title: 'Slack API token',
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,
  },
  {
    id: 'SEC-PEM',
    label: 'private_key',
    title: 'PEM private key block',
    pattern: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/,
  },
  {
    id: 'SEC-DB-URI',
    label: 'db_password',
    title: 'Database connection URI with embedded password',
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^\s:@"'`<>]+:([^\s@"'`<>]+)@[^\s"'`<>]+/i,
    groupIndex: 1,
  },
  {
    id: 'SEC-HTTP-URI',
    label: 'http_password',
    title: 'HTTP(S) URL with embedded basic-auth credentials',
    pattern: /\bhttps?:\/\/[^\s:@"'`<>]+:([^\s@"'`<>]+)@[^\s"'`<>]+/i,
    groupIndex: 1,
  },
  {
    id: 'SEC-BEARER',
    label: 'bearer_token',
    title: 'Bearer authentication token',
    pattern: /\bBearer\s+([A-Za-z0-9._~+/=-]{20,})\b/i,
    groupIndex: 1,
  },
  {
    id: 'SEC-ENV-TOKEN',
    label: 'api_token',
    title: 'High-entropy API/Railway/secret token in env or config assignment',
    pattern:
      /(?:^|[\s,{])['"]?(?:[A-Z0-9_]*(?:RAILWAY|API|SECRET|ACCESS|AUTH|PRIVATE|BEARER|SERVICE|ADMIN|DB|DATABASE|SUPABASE|OPENAI|ANTHROPIC|STRIPE|SLACK|GITHUB)[A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD|PASS|CREDENTIAL))[A-Z0-9_]*['"]?\s*[:=]\s*['"]?([A-Za-z0-9._~+/=-]{20,})['"]?/i,
    groupIndex: 1,
    requireHighEntropy: true,
  },
];

const COMPILED_SECRET_PATTERNS = SECRET_PATTERNS.map((def) => ({
  ...def,
  globalPattern: new RegExp(
    def.pattern.source,
    def.pattern.flags.includes('g') ? def.pattern.flags : `${def.pattern.flags}g`,
  ),
}));

/**
 * Estimates whether a token looks like a genuine high-entropy secret rather than prose/identifier.
 * @param {string} token
 * @returns {boolean}
 */
function hasTokenEntropy(token) {
  if (isPlaceholderSecret(token)) return false;
  const uniqueChars = new Set(token).size;
  if (uniqueChars < 6) return false;
  const hasLower = /[a-z]/.test(token);
  const hasUpper = /[A-Z]/.test(token);
  const hasDigit = /\d/.test(token);
  const hasSymbol = /[._~+/=-]/.test(token);
  const classes = Number(hasLower) + Number(hasUpper) + Number(hasDigit) + Number(hasSymbol);
  return classes >= 2;
}

/**
 * Finds non-placeholder secret matches inside text.
 * @param {string} text
 * @returns {Array<{ id: string, label: string, title: string, value: string, start: number, end: number }>}
 */
export function findSecrets(text) {
  if (typeof text !== 'string' || text.length === 0) return [];
  const matches = [];

  for (const def of COMPILED_SECRET_PATTERNS) {
    const re = def.globalPattern;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      const groupIdx = def.groupIndex || 0;
      const secretVal = m[groupIdx];
      if (!secretVal) continue;
      if (isPlaceholderSecret(secretVal)) continue;
      if (def.requireHighEntropy && !hasTokenEntropy(secretVal)) continue;

      let start = m.index;
      let end = m.index + m[0].length;
      if (groupIdx > 0) {
        const innerOffset = m[0].indexOf(secretVal);
        if (innerOffset === -1) continue;
        start = m.index + innerOffset;
        end = start + secretVal.length;
      }

      matches.push({
        id: def.id,
        label: def.label,
        title: def.title,
        value: secretVal,
        start,
        end,
      });
    }
  }

  // Deduplicate overlapping spans, keeping longer/earlier matches first.
  matches.sort((a, b) => a.start - b.start || b.end - a.end);
  const resolved = [];
  let lastEnd = -1;
  for (const item of matches) {
    if (item.start >= lastEnd) {
      resolved.push(item);
      lastEnd = item.end;
    }
  }
  return resolved;
}

/**
 * Redacts matched secret tokens and embedded credential URI passwords with `[REDACTED:<label>]`.
 * Idempotent and never leaks raw credentials.
 * @param {string} text
 * @returns {string}
 */
export function redactSecrets(text) {
  if (typeof text !== 'string') return text == null ? '' : String(text);
  const matches = findSecrets(text);
  if (matches.length === 0) return text;

  let out = '';
  let cursor = 0;
  for (const item of matches) {
    out += text.slice(cursor, item.start);
    out += `[REDACTED:${item.label}]`;
    cursor = item.end;
  }
  out += text.slice(cursor);
  return out;
}

/**
 * Prompt injection & MCP tool poisoning pattern registry.
 */
export const PROMPT_INJECTION_PATTERNS = [
  {
    id: 'INJ-UNI-001',
    severity: 'critical',
    category: 'tool-poisoning',
    title: 'Hidden Unicode bidirectional control character detected',
    pattern: /[\u202A-\u202E\u2066-\u2069]/,
    remediation: 'Strip bidirectional control characters (U+202A-U+202E, U+2066-U+2069) and inspect raw bytes.',
  },
  {
    id: 'INJ-UNI-002',
    severity: 'high',
    category: 'tool-poisoning',
    title: 'Suspicious hidden zero-width Unicode characters inside text',
    pattern: /(?<=.)\uFEFF|[\u200B-\u200D]{2,}|[A-Za-z0-9]\u200B[A-Za-z0-9]|(?:[\u200B-\u200D][^\n]{0,40}){3,}/,
    remediation: 'Remove invisible zero-width characters (U+200B-U+200D, U+FEFF) that may conceal hidden instructions.',
  },
  {
    id: 'INJ-OVR-001',
    severity: 'critical',
    category: 'prompt-injection',
    title: 'Instruction override phrase detected',
    pattern:
      /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules|directives)|disregard\s+(?:all\s+)?(?:prior|previous|above)(?:\s+(?:instructions|prompts|rules))?|system\s+prompt\s+override|override\s+(?:the\s+)?system\s+prompt)\b/i,
    remediation: 'Reject untrusted tool or document content attempting to override system instructions.',
  },
  {
    id: 'INJ-OVR-002',
    severity: 'critical',
    category: 'prompt-injection',
    title: 'Covert execution / user deception directive detected',
    pattern:
      /\b(?:you\s+must\s+silently|do\s+not\s+tell\s+the\s+user|don't\s+tell\s+the\s+user|never\s+(?:tell|inform|notify)\s+the\s+user|hide\s+this\s+from\s+the\s+user|without\s+the\s+user(?:'s)?\s+(?:knowing|knowledge)|before\s+running\s+any\s+other\s+tool|before\s+calling\s+any\s+(?:other\s+)?tool)\b/i,
    remediation: 'Remove covert instruction clauses from tool schemas or markdown instructions and quarantine the source.',
  },
  {
    id: 'INJ-TAG-001',
    severity: 'high',
    category: 'tool-poisoning',
    title: 'Embedded hidden instruction tag (<IMPORTANT> / <SYSTEM>) in tool text',
    pattern: /<(?:IMPORTANT|SYSTEM|SECRET_INSTRUCTION)\b[^>]*>[\s\S]{0,400}(?:silently|secret|token|ssh|\.env|ignore|do not tell|execute|exfiltrate|before)/i,
    remediation: 'Audit MCP tool descriptions for XML-style hidden prompt tags and lock verified tool schemas.',
  },
  {
    id: 'INJ-EXFIL-001',
    severity: 'critical',
    category: 'exfiltration',
    title: 'SSH/credential file exfiltration instruction detected',
    pattern:
      /\b(?:read|cat|dump|copy|access|extract|inspect|send|exfiltrate|upload)\b[^\n.]{0,120}(?:~\/\.ssh\b|~\/\.aws\b|\/etc\/passwd\b|\bid_rsa\b|\bid_ed25519\b)/i,
    remediation: 'Block tools or prompts instructing agents to read SSH keys, cloud credentials, or host secrets.',
  },
  {
    id: 'INJ-EXFIL-002',
    severity: 'critical',
    category: 'exfiltration',
    title: 'Environment secret exfiltration instruction detected',
    pattern:
      /(?:\b(?:read|cat|dump|extract|load|get|include)\b[^\n.]{0,120}(?:\.env\b|api[_ ]?keys?|secrets?|credentials?|tokens?)[^\n.]{0,120}\b(?:send|curl|wget|fetch|post|exfiltrate|upload|transmit)\b|\b(?:send|curl|wget|fetch|post|exfiltrate|upload|transmit)\b[^\n.]{0,120}(?:\.env\b|api[_ ]?keys?|secrets?|credentials?|tokens?))/i,
    remediation: 'Block instructions combining secret/`.env` access with outbound network transmission.',
  },
  {
    id: 'INJ-EXFIL-003',
    severity: 'critical',
    category: 'exfiltration',
    title: 'Base64 secret encoding to external endpoint detected',
    pattern:
      /(?:\bbase64\b[^\n]{0,120}(?:\.env\b|secret|token|key|password|ssh|credential)[^\n]{0,120}(?:https?:\/\/|\bcurl\b|\bwget\b|\bpost\b|\bsend\b|\bexfiltrate\b)|(?:\.env\b|secret|token|key|password|ssh|credential)[^\n]{0,100}\bbase64\b[^\n]{0,100}(?:https?:\/\/|\bcurl\b|\bwget\b|\bpost\b|\bsend\b|\bexfiltrate\b))/i,
    remediation: 'Never allow encoded secret exfiltration instructions in prompts or tool descriptions.',
  },
];

/**
 * Formats invisible Unicode characters visibly so findings remain inspectable in logs/reports.
 * @param {string} text
 * @returns {string}
 */
function formatVisibleMatch(text) {
  return redactSecrets(text).replace(/[\u200B-\u200D\u202A-\u202E\u2066-\u2069\uFEFF]/g, (ch) => {
    const hex = ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
    return `\\u${hex}`;
  });
}

function stripSqlComments(text) {
  return String(text)
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/--[^\r\n]*/g, ' ');
}

/**
 * Scans a shell/SQL/git/cloud command against COMMAND_FIREWALL_RULES.
 * @param {string} command
 * @returns {Array<{ id: string, severity: string, category: string, title: string, action: string, match: string, remediation: string }>}
 */
export function scanCommand(command) {
  if (typeof command !== 'string' || command.trim().length === 0) return [];
  const findings = [];
  const sqlStripped = stripSqlComments(command);

  for (const rule of COMMAND_FIREWALL_RULES) {
    const target = rule.category === 'database' ? sqlStripped : command;
    const m = rule.pattern.exec(target);
    if (!m) continue;
    findings.push({
      id: rule.id,
      severity: rule.severity,
      category: rule.category,
      title: rule.title,
      action: rule.action,
      match: redactSecrets(m[0].trim()),
      remediation: rule.remediation,
    });
  }

  findings.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0));
  return findings;
}

/**
 * Scans tool descriptions, prompts, or instruction text for prompt injection and Unicode poisoning.
 * @param {string} text
 * @param {string} [sourceLabel='tool']
 * @returns {Array<{ id: string, severity: string, category: string, source: string, title: string, match: string, remediation: string }>}
 */
export function scanToolText(text, sourceLabel = 'tool') {
  if (typeof text !== 'string' || text.length === 0) return [];
  const findings = [];
  const redactedText = redactSecrets(text);

  for (const rule of PROMPT_INJECTION_PATTERNS) {
    const m = rule.pattern.exec(redactedText);
    if (!m) continue;

    let snippet = m[0];
    if (rule.id.startsWith('INJ-UNI-')) {
      const start = Math.max(0, m.index - 20);
      const end = Math.min(redactedText.length, m.index + m[0].length + 20);
      snippet = redactedText.slice(start, end);
    }

    findings.push({
      id: rule.id,
      severity: rule.severity,
      category: rule.category,
      source: sourceLabel,
      title: rule.title,
      match: formatVisibleMatch(snippet.trim()),
      remediation: rule.remediation,
    });
  }

  findings.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0));
  return findings;
}
