import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import vm from 'node:vm';
import { formatAuditHtml, formatAuditMarkdown } from '../src/formatters.js';
import { createLockfile } from '../src/lock.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN_PATH = path.join(REPO_ROOT, 'bin', 'agentgate.js');
const WEB_DIR = path.join(REPO_ROOT, 'web');

function makeSyntheticAnthropicKey() {
  return ['sk', 'ant', 'api03', '9'.repeat(32)].join('-');
}

function makeSyntheticGithubToken() {
  return ['ghp', 'MnOpQrStUvWxYz1234567890AbCdEfGh'].join('_');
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

test('formatAuditMarkdown produces valid GFM tables, escapes pipes/backticks, redacts secrets, and handles 0 findings', () => {
  const anthropicKey = makeSyntheticAnthropicKey();
  const ghToken = makeSyntheticGithubToken();

  const report = {
    targetDir: '/tmp/dir`with`backticks',
    scannedFiles: 3,
    skippedFiles: 1,
    score: 60,
    grade: 'C',
    summary: { critical: 1, high: 1, medium: 0, low: 0, total: 2 },
    findings: [
      {
        id: 'AG-CRED-001',
        severity: 'critical',
        category: 'credentials',
        file: 'dir|name/`mcp`.json',
        line: 12,
        title: `Token leak | \`env\` ${anthropicKey}`,
        detail: 'Hardcoded secret',
        snippet: `ANTHROPIC_API_KEY="${anthropicKey}" | echo \`oops\``,
        remediation: `Rotate ${ghToken} | use \${ENV_VAR}`,
      },
      {
        id: 'AG-MCP-001',
        severity: 'high',
        category: 'supply-chain',
        file: 'settings.json',
        line: 4,
        title: 'Unpinned MCP package\nwith newline',
        snippet: '',
        remediation: '',
      },
    ],
  };

  const md = formatAuditMarkdown(report);

  assert.match(md, /^## AgentGate Security Audit Report/m);
  assert.match(md, /\| Severity \| Count \|\n\| --- \| ---: \|/);
  assert.match(md, /\| Critical \| 1 \|/);
  assert.match(md, /\| \*\*Total\*\* \| \*\*2\*\* \|/);
  assert.match(md, /\| Severity \| Rule \| Location \| Title \| Snippet \| Remediation \|/);
  assert.match(md, /\| --- \| --- \| --- \| --- \| --- \| --- \|/);

  // Escaped pipes and backticks
  assert.equal(md.includes('\\|'), true, 'Pipe characters must be escaped in GFM cells');
  assert.equal(md.includes('\\`'), true, 'Backtick characters must be escaped in GFM markdown');

  // Every finding table row should still have exactly 6 columns (7 unescaped pipes)
  const tableRows = md
    .split('\n')
    .filter((line) => line.startsWith('| CRITICAL |') || line.startsWith('| HIGH |'));
  assert.equal(tableRows.length, 2);
  for (const row of tableRows) {
    const unescapedPipes = row.replace(/\\\|/g, '').match(/\|/g) || [];
    assert.equal(unescapedPipes.length, 7, `Row column boundary broken: ${row}`);
  }

  // Raw secrets must never appear
  assert.equal(md.includes(anthropicKey), false, 'Markdown output leaked raw Anthropic key');
  assert.equal(md.includes(ghToken), false, 'Markdown output leaked raw GitHub token');

  // 0 findings case
  const cleanMd = formatAuditMarkdown({
    targetDir: '.',
    scannedFiles: 2,
    skippedFiles: 0,
    score: 100,
    grade: 'A',
    summary: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
    findings: [],
  });
  assert.match(cleanMd, /No security findings detected\./);
  assert.equal(cleanMd.includes('### Findings'), false);
});

test('formatAuditHtml outputs self-contained HTML5, escapes XSS payloads across all fields, and redacts secrets', () => {
  const anthropicKey = makeSyntheticAnthropicKey();
  const xssTag = '<script>alert(1)</script>';
  const xssAttr = '" onclick="x';

  const report = {
    targetDir: `/tmp/${xssTag}${xssAttr}`,
    scannedFiles: 1,
    skippedFiles: 0,
    score: 75,
    grade: 'B',
    summary: { critical: 1, high: 0, medium: 0, low: 0, total: 1 },
    findings: [
      {
        id: 'AG-CRED-001',
        severity: 'critical',
        category: 'credentials',
        file: `file-${xssTag}${xssAttr}.json`,
        line: 7,
        title: `title-${xssTag}${xssAttr} ${anthropicKey}`,
        detail: `detail-${xssTag}${xssAttr}`,
        snippet: `snippet-${xssTag}${xssAttr} ${anthropicKey}`,
        remediation: `remediation-${xssTag}${xssAttr}`,
      },
    ],
  };

  const html = formatAuditHtml(report, { version: '0.2.0' });

  assert.match(html, /^<!doctype html>/i);
  assert.equal(/<script/i.test(html), false, 'HTML report must contain zero <script tags');
  assert.equal(/https?:\/\//i.test(html), false, 'HTML report must contain zero external http(s) URLs');
  assert.equal(html.includes(anthropicKey), false, 'HTML report must redact raw secrets');

  // Ensure raw XSS payloads are never rendered unescaped
  assert.equal(html.includes(xssTag), false);
  assert.equal(html.includes(xssAttr), false);

  const escapedPayload = '&lt;script&gt;alert(1)&lt;/script&gt;&quot; onclick=&quot;x';
  for (const fieldPrefix of ['file-', 'title-', 'detail-', 'snippet-', 'remediation-']) {
    assert.equal(
      html.includes(`${fieldPrefix}${escapedPayload}`),
      true,
      `Expected escaped XSS payload in ${fieldPrefix}`,
    );
  }

  // 0 findings case
  const cleanHtml = formatAuditHtml({
    targetDir: '.',
    scannedFiles: 4,
    skippedFiles: 0,
    score: 100,
    grade: 'A',
    summary: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
    findings: [],
  });
  assert.match(cleanHtml, /empty-state/);
  assert.match(cleanHtml, /No security findings detected/);
});

test('CLI audit --markdown, --html, and --github-summary work end-to-end without leaking secrets', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentgate-formatters-cli-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const anthropicKey = makeSyntheticAnthropicKey();
  const mcpPath = path.join(tmpDir, '.mcp.json');
  fs.writeFileSync(
    mcpPath,
    JSON.stringify(
      {
        mcpServers: {
          demo: {
            command: 'npx',
            args: ['-y', '@acme/unpinned-mcp'],
            env: {
              ANTHROPIC_API_KEY: anthropicKey,
            },
          },
        },
      },
      null,
      2,
    ),
    'utf8',
  );

  // --markdown
  const mdRes = await runCli(['audit', tmpDir, '--markdown', '--fail-on', 'none']);
  assert.equal(mdRes.code, 0, mdRes.stderr);
  assert.match(mdRes.stdout, /^## AgentGate Security Audit Report/m);
  assert.match(mdRes.stdout, /AG-CRED-001/);
  assert.match(mdRes.stdout, /AG-MCP-001/);
  assert.equal(mdRes.stdout.includes(anthropicKey), false);

  // --html
  const htmlRes = await runCli(['audit', tmpDir, '--html', '--fail-on', 'none']);
  assert.equal(htmlRes.code, 0, htmlRes.stderr);
  assert.match(htmlRes.stdout.trimStart(), /^<!doctype html>/i);
  assert.equal(/<script/i.test(htmlRes.stdout), false);
  assert.equal(htmlRes.stdout.includes(anthropicKey), false);

  // --github-summary writes markdown to GITHUB_STEP_SUMMARY
  const summaryPath = path.join(tmpDir, 'gh-step-summary.md');
  const summaryRes = await runCli(['audit', tmpDir, '--json', '--github-summary', '--fail-on', 'none'], {
    env: {
      ...process.env,
      GITHUB_STEP_SUMMARY: summaryPath,
    },
  });
  assert.equal(summaryRes.code, 0, summaryRes.stderr);
  const parsedJson = JSON.parse(summaryRes.stdout);
  assert.ok(parsedJson.summary.total >= 2);

  assert.equal(fs.existsSync(summaryPath), true, 'GITHUB_STEP_SUMMARY file must be created');
  const summaryContent = fs.readFileSync(summaryPath, 'utf8');
  assert.match(summaryContent, /## AgentGate Security Audit Report/);
  assert.match(summaryContent, /\| Severity \| Count \|/);
  assert.equal(summaryContent.includes(anthropicKey), false);
});

test('Web Tab 4 HTML has valid ARIA tab/panel wiring and zero inline handlers', () => {
  const indexHtml = fs.readFileSync(path.join(WEB_DIR, 'index.html'), 'utf8');

  assert.match(
    indexHtml,
    /<button[^>]*role="tab"[^>]*id="tab-lockfile"[^>]*aria-controls="panel-lockfile"|<button[^>]*id="tab-lockfile"[^>]*role="tab"/s,
  );
  assert.match(
    indexHtml,
    /<button[^>]*id="tab-lockfile"[^>]*aria-selected="false"[^>]*aria-controls="panel-lockfile"/s,
  );
  assert.match(
    indexHtml,
    /<section[^>]*id="panel-lockfile"[^>]*role="tabpanel"[^>]*aria-labelledby="tab-lockfile"/s,
  );

  // Required Tab 4 interactive IDs & presets
  for (const id of [
    'lock-baseline-input',
    'lock-current-input',
    'lock-status-banner',
    'lock-diff-list',
    'lockfile-json-preview',
    'lockfile-verify-btn',
    'lockfile-clear-btn',
  ]) {
    assert.equal(indexHtml.includes(`id="${id}"`), true, `Missing Tab 4 element #${id}`);
  }
  assert.equal(indexHtml.includes('data-lock-preset="rugpull"'), true);
  assert.equal(indexHtml.includes('data-lock-preset="clean"'), true);

  // Zero inline event handlers or inline scripts
  assert.equal(/<[a-zA-Z0-9-]+\b[^>]*\son[a-z]+\s*=/i.test(indexHtml), false);
  assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(indexHtml), false);
});

test('Web Tab 4 JS passes node --check, avoids DOM XSS sinks, and matches CLI canonical lockfile hashes', async () => {
  const appJsPath = path.join(WEB_DIR, 'app.js');
  const appJs = fs.readFileSync(appJsPath, 'utf8');

  await execFileAsync(process.execPath, ['--check', appJsPath]);

  assert.equal(/\.innerHTML\b/.test(appJs), false);
  assert.equal(/\.outerHTML\b/.test(appJs), false);
  assert.equal(/\binsertAdjacentHTML\b/.test(appJs), false);
  assert.equal(/\beval\s*\(/.test(appJs), false);

  // Execute web/app.js in a minimal DOM sandbox to verify Tab 4 runtime logic & hash parity
  function createMockElement(tagName = 'div', id = '') {
    const listeners = new Map();
    const classes = new Set();
    const children = [];
    const el = {
      tagName: tagName.toUpperCase(),
      id,
      value: '',
      checked: false,
      hidden: false,
      tabIndex: 0,
      textContent: '',
      title: '',
      min: '0',
      max: '100',
      dataset: {},
      attributes: new Map(),
      children,
      classList: {
        add: (...names) => names.forEach((n) => classes.add(n)),
        remove: (...names) => names.forEach((n) => classes.delete(n)),
        toggle: (n, force) => (force ? classes.add(n) : classes.delete(n)),
        contains: (n) => classes.has(n),
      },
      setAttribute: (k, v) => el.attributes.set(k, String(v)),
      getAttribute: (k) => el.attributes.get(k) ?? null,
      addEventListener: (type, fn) => {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      dispatchEvent: (type, ev = {}) => {
        for (const fn of listeners.get(type) || []) fn(ev);
      },
      appendChild: (child) => {
        children.push(child);
        return child;
      },
      append: (...nodes) => {
        children.push(...nodes);
      },
      replaceChildren: (...nodes) => {
        children.length = 0;
        children.push(...nodes);
      },
      closest: () => createMockElement('div'),
      scrollIntoView: () => {},
      focus: () => {},
      select: () => {},
      remove: () => {},
    };
    return el;
  }

  const elementsById = new Map();
  const getEl = (id) => {
    if (!elementsById.has(id)) {
      elementsById.set(id, createMockElement('div', id));
    }
    return elementsById.get(id);
  };

  const tabAuditor = getEl('tab-auditor');
  tabAuditor.setAttribute('aria-controls', 'panel-auditor');
  const tabLockfile = getEl('tab-lockfile');
  tabLockfile.setAttribute('aria-controls', 'panel-lockfile');

  const presetRugpullBtn = createMockElement('button');
  presetRugpullBtn.dataset.lockPreset = 'rugpull';
  const presetCleanBtn = createMockElement('button');
  presetCleanBtn.dataset.lockPreset = 'clean';

  const domListeners = new Map();
  const documentMock = {
    body: createMockElement('body'),
    getElementById: getEl,
    createElement: (tag) => createMockElement(tag),
    createTextNode: (text) => ({ nodeType: 3, textContent: String(text) }),
    querySelectorAll: (selector) => {
      if (selector === '[role="tab"]') return [tabAuditor, tabLockfile];
      if (selector === '[role="tabpanel"]') return [getEl('panel-auditor'), getEl('panel-lockfile')];
      if (selector === '[data-lock-preset]') return [presetRugpullBtn, presetCleanBtn];
      return [];
    },
    addEventListener: (type, fn) => {
      if (!domListeners.has(type)) domListeners.set(type, []);
      domListeners.get(type).push(fn);
    },
  };

  const windowMock = {
    setTimeout,
    clearTimeout,
  };

  vm.runInNewContext(appJs, {
    document: documentMock,
    window: windowMock,
    navigator: {},
    TextEncoder,
    Uint8Array,
    Uint32Array,
    DataView,
    crypto: globalThis.crypto,
    console,
  });

  async function waitFor(predicate, timeoutMs = 1000) {
    const start = Date.now();
    while (!predicate()) {
      if (Date.now() - start > timeoutMs) {
        throw new Error('Timed out waiting for async Tab 4 verification');
      }
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  }

  for (const fn of domListeners.get('DOMContentLoaded') || []) {
    fn();
  }

  // Wait for async WebCrypto / fallback SHA-256 verification to settle
  await waitFor(() => getEl('lockfile-json-preview').textContent.trim().startsWith('{'));

  // Default preset on load is rugpull (read_docs poisoned/modified, list_files schema modified, exec_shell added)
  assert.equal(getEl('lock-status-badge').textContent, 'DRIFT / POISONING DETECTED');
  assert.equal(getEl('lock-count-added').textContent, '1');
  assert.equal(getEl('lock-count-removed').textContent, '0');
  assert.equal(getEl('lock-count-modified').textContent, '2');
  assert.ok(Number(getEl('lock-count-poisoned').textContent) >= 1);

  // Switch to clean preset (reordered JSON keys & reordered tools array)
  presetCleanBtn.dispatchEvent('click');
  await waitFor(() => getEl('lock-status-badge').textContent === 'VERIFIED');

  assert.equal(getEl('lock-status-badge').textContent, 'VERIFIED');
  assert.match(getEl('lock-status-title').textContent, /PASS: Verified/);
  assert.equal(getEl('lock-count-added').textContent, '0');
  assert.equal(getEl('lock-count-removed').textContent, '0');
  assert.equal(getEl('lock-count-modified').textContent, '0');
  assert.equal(getEl('lock-count-poisoned').textContent, '0');

  // Verify canonical lockfile SHA-256 hashes from web/app.js match src/lock.js createLockfile()
  const webLockfile = JSON.parse(getEl('lockfile-json-preview').textContent);
  const baselineObj = JSON.parse(getEl('lock-baseline-input').value);
  const cliLockfile = createLockfile(baselineObj, { createdAt: webLockfile.createdAt });
  assert.deepEqual(webLockfile, cliLockfile);
});
