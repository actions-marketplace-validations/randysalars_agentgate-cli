/**
 * AgentGate audit report formatters: plain/ANSI text, JSON, SARIF 2.1.0, Markdown, and offline HTML.
 * Pure Node.js ESM, zero external dependencies.
 */

import { redactSecrets } from './rules.js';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
};

function paint(text, code, useColor) {
  if (!useColor) return String(text);
  return `${code}${text}${ANSI.reset}`;
}

function severityColor(severity) {
  switch (severity) {
    case 'critical':
      return ANSI.red;
    case 'high':
      return ANSI.magenta;
    case 'medium':
      return ANSI.yellow;
    case 'low':
      return ANSI.cyan;
    default:
      return ANSI.blue;
  }
}

function gradeColor(grade) {
  switch (grade) {
    case 'A':
      return ANSI.green;
    case 'B':
      return ANSI.cyan;
    case 'C':
      return ANSI.yellow;
    default:
      return ANSI.red;
  }
}

function sarifLevel(severity) {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
    default:
      return 'note';
  }
}

function normalizeSarifUri(filePath) {
  return String(filePath || 'unknown').replace(/\\/g, '/').replace(/^\.\//, '');
}

/**
 * Formats an audit report as human-readable plain or ANSI-colored text.
 * @param {object} report
 * @param {{ color?: boolean }} [options]
 * @returns {string}
 */
export function formatAuditText(report, options = {}) {
  const useColor = Boolean(options.color);
  const summary = report?.summary || { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
  const findings = Array.isArray(report?.findings) ? report.findings : [];

  const lines = [];
  lines.push(paint('AgentGate Security Audit Report', ANSI.bold, useColor));
  lines.push(`Target:   ${report?.targetDir || '.'}`);
  lines.push(`Scanned:  ${report?.scannedFiles ?? 0} file(s) (${report?.skippedFiles ?? 0} skipped)`);
  lines.push(
    `Score:    ${paint(`${report?.score ?? 100}/100 (Grade ${report?.grade ?? 'A'})`, gradeColor(report?.grade), useColor)}`,
  );
  lines.push(
    `Summary:  ${summary.total} total (critical: ${summary.critical}, high: ${summary.high}, medium: ${summary.medium}, low: ${summary.low})`,
  );

  if (findings.length === 0) {
    lines.push('');
    lines.push(paint('No security findings detected.', ANSI.green, useColor));
    return lines.join('\n');
  }

  lines.push('');
  lines.push(paint('Findings:', ANSI.bold, useColor));

  for (const f of findings) {
    const sevBadge = paint(`[${String(f.severity || 'low').toUpperCase()}]`, severityColor(f.severity), useColor);
    const idTag = paint(f.id || 'AG-UNK', ANSI.bold, useColor);
    const loc = `${f.file || 'unknown'}:${f.line || 1}`;
    lines.push(`${sevBadge} ${idTag} ${f.title || ''}`);
    lines.push(`  Location:    ${loc}`);
    if (f.detail) {
      lines.push(`  Detail:      ${f.detail}`);
    }
    if (f.snippet) {
      lines.push(`  Snippet:     ${f.snippet}`);
    }
    if (f.remediation) {
      lines.push(`  Remediation: ${f.remediation}`);
    }
  }

  return lines.join('\n');
}

/**
 * Formats an audit report as formatted JSON.
 * @param {object} report
 * @returns {string}
 */
export function formatAuditJson(report) {
  return JSON.stringify(report, null, 2);
}

/**
 * Formats an audit report as SARIF 2.1.0 JSON.
 * @param {object} report
 * @param {{ toolName?: string, version?: string, informationUri?: string }} [options]
 * @returns {string}
 */
export function formatAuditSarif(report, options = {}) {
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const rules = [];
  const ruleIndexMap = new Map();

  for (const f of findings) {
    const ruleId = f.id || 'AG-000';
    if (ruleIndexMap.has(ruleId)) continue;
    const index = rules.length;
    ruleIndexMap.set(ruleId, index);
    rules.push({
      id: ruleId,
      name: ruleId,
      shortDescription: {
        text: f.title || ruleId,
      },
      fullDescription: {
        text: f.detail || f.title || ruleId,
      },
      help: {
        text: f.remediation || 'Review and remediate the flagged agent security issue.',
      },
      defaultConfiguration: {
        level: sarifLevel(f.severity),
      },
      properties: {
        category: f.category || 'security',
        severity: f.severity || 'medium',
      },
    });
  }

  const results = findings.map((f) => {
    const ruleId = f.id || 'AG-000';
    const messageParts = [f.title || ruleId];
    if (f.detail) messageParts.push(f.detail);
    if (f.remediation) messageParts.push(`Remediation: ${f.remediation}`);

    return {
      ruleId,
      ruleIndex: ruleIndexMap.get(ruleId),
      level: sarifLevel(f.severity),
      message: {
        text: messageParts.join(' '),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: normalizeSarifUri(f.file),
              uriBaseId: '%SRCROOT%',
            },
            region: {
              startLine: Math.max(1, Number(f.line) || 1),
            },
          },
        },
      ],
      properties: {
        severity: f.severity || 'medium',
        category: f.category || 'security',
        ...(f.snippet ? { snippet: f.snippet } : {}),
      },
    };
  });

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: options.toolName || 'AgentGate',
            version: options.version || '0.2.2',
            informationUri: options.informationUri || 'https://github.com/randysalars/agentgate-cli',
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

function escapeMarkdownText(value) {
  return redactSecrets(String(value ?? ''))
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/`/g, '\\`')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .trim();
}

function escapeMarkdownCell(value) {
  return escapeMarkdownText(value).replace(/\|/g, '\\|');
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function gradeBadgeTone(grade) {
  switch (String(grade || 'A').toUpperCase()) {
    case 'A':
      return 'tone-teal';
    case 'B':
      return 'tone-blue';
    case 'C':
      return 'tone-amber';
    default:
      return 'tone-coral';
  }
}

function severityBadgeTone(severity) {
  switch (String(severity || 'low').toLowerCase()) {
    case 'critical':
      return 'tone-coral';
    case 'high':
      return 'tone-amber';
    case 'medium':
      return 'tone-blue';
    case 'low':
    default:
      return 'tone-teal';
  }
}

/**
 * Formats an audit report as GitHub-Flavored Markdown suitable for PR comments and $GITHUB_STEP_SUMMARY.
 * @param {object} report
 * @returns {string}
 */
export function formatAuditMarkdown(report) {
  const summary = report?.summary || { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const score = report?.score ?? 100;
  const grade = report?.grade ?? 'A';
  const targetDir = escapeMarkdownText(report?.targetDir || '.');
  const scannedFiles = Number(report?.scannedFiles ?? 0);
  const skippedFiles = Number(report?.skippedFiles ?? 0);

  const lines = [];
  lines.push('## AgentGate Security Audit Report');
  lines.push('');
  lines.push(`- **Target:** \`${targetDir}\``);
  lines.push(`- **Score:** **${escapeMarkdownText(score)}/100 (Grade ${escapeMarkdownText(grade)})**`);
  lines.push(`- **Scanned:** ${scannedFiles} file(s) (${skippedFiles} skipped)`);
  lines.push('');
  lines.push('### Severity Summary');
  lines.push('');
  lines.push('| Severity | Count |');
  lines.push('| --- | ---: |');
  lines.push(`| Critical | ${Number(summary.critical ?? 0)} |`);
  lines.push(`| High | ${Number(summary.high ?? 0)} |`);
  lines.push(`| Medium | ${Number(summary.medium ?? 0)} |`);
  lines.push(`| Low | ${Number(summary.low ?? 0)} |`);
  lines.push(`| **Total** | **${Number(summary.total ?? findings.length)}** |`);
  lines.push('');

  if (findings.length === 0) {
    lines.push('No security findings detected.');
    return lines.join('\n');
  }

  lines.push('### Findings');
  lines.push('');
  lines.push('| Severity | Rule | Location | Title | Snippet | Remediation |');
  lines.push('| --- | --- | --- | --- | --- | --- |');

  for (const f of findings) {
    const sev = escapeMarkdownCell(String(f.severity || 'low').toUpperCase());
    const id = escapeMarkdownCell(f.id || 'AG-UNK');
    const loc = escapeMarkdownCell(`${f.file || 'unknown'}:${Math.max(1, Number(f.line) || 1)}`);
    const title = escapeMarkdownCell(f.title || '');
    const snippet = f.snippet ? escapeMarkdownCell(f.snippet) : '—';
    const remediation = f.remediation ? escapeMarkdownCell(f.remediation) : '—';
    lines.push(`| ${sev} | ${id} | ${loc} | ${title} | ${snippet} | ${remediation} |`);
  }

  return lines.join('\n');
}

/**
 * Formats an audit report as a self-contained offline HTML5 document with no external dependencies or scripts.
 * @param {object} report
 * @param {{ version?: string }} [options={}]
 * @returns {string}
 */
export function formatAuditHtml(report, options = {}) {
  const summary = report?.summary || { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const score = Number(report?.score ?? 100);
  const grade = String(report?.grade ?? 'A');
  const targetDir = escapeHtml(redactSecrets(String(report?.targetDir || '.')));
  const scannedFiles = Number(report?.scannedFiles ?? 0);
  const skippedFiles = Number(report?.skippedFiles ?? 0);
  const version = escapeHtml(options?.version || '0.2.2');
  const gradeTone = gradeBadgeTone(grade);

  const findingCardsHtml =
    findings.length === 0
      ? `<div class="empty-state">
          <span class="pill tone-teal">PASS</span>
          <p>No security findings detected across ${scannedFiles} scanned file(s).</p>
        </div>`
      : findings
          .map((f) => {
            const sevRaw = String(f.severity || 'low').toLowerCase();
            const sevTone = severityBadgeTone(sevRaw);
            const sevLabel = escapeHtml(sevRaw.toUpperCase());
            const ruleId = escapeHtml(f.id || 'AG-UNK');
            const category = escapeHtml(f.category || 'security');
            const title = escapeHtml(redactSecrets(String(f.title || '')));
            const location = escapeHtml(`${f.file || 'unknown'}:${Math.max(1, Number(f.line) || 1)}`);
            const detail = f.detail ? escapeHtml(redactSecrets(String(f.detail))) : '';
            const snippet = f.snippet ? escapeHtml(redactSecrets(String(f.snippet))) : '';
            const remediation = f.remediation
              ? escapeHtml(redactSecrets(String(f.remediation)))
              : '';

            return `<article class="finding-card">
          <div class="finding-head">
            <div class="finding-badges">
              <span class="pill ${sevTone}">${sevLabel}</span>
              <span class="rule-tag">${ruleId}</span>
              <span class="cat-tag">${category}</span>
            </div>
            <span class="location-tag">${location}</span>
          </div>
          <h3 class="finding-title">${title}</h3>
          ${detail ? `<p class="finding-detail">${detail}</p>` : ''}
          ${snippet ? `<pre class="finding-snippet"><code>${snippet}</code></pre>` : ''}
          ${remediation ? `<p class="finding-remediation"><strong>Remediation:</strong> ${remediation}</p>` : ''}
        </article>`;
          })
          .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AgentGate Security Audit Report</title>
  <style>
    :root {
      --bg-canvas: #0B1117;
      --bg-surface: #121A23;
      --bg-surface-alt: #16202B;
      --bg-code: #0D151E;
      --border-hairline: #1D2936;
      --border-strong: #2C3D4F;
      --ink-primary: #F2F5F8;
      --ink-muted: #9FB0C3;
      --accent-teal: #2DD4BF;
      --accent-teal-bg: #0D2D2B;
      --accent-teal-border: #1A5C54;
      --accent-amber: #F59E0B;
      --accent-amber-bg: #2C200B;
      --accent-amber-border: #63440F;
      --accent-coral: #F87171;
      --accent-coral-bg: #321419;
      --accent-coral-border: #6D262D;
      --accent-blue: #60A5FA;
      --accent-blue-bg: #112238;
      --accent-blue-border: #254B78;
      --font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      --font-mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
    }
    * { box-sizing: border-box; }
    html {
      color-scheme: dark;
      background-color: var(--bg-canvas);
      color: var(--ink-primary);
      font-family: var(--font-sans);
      line-height: 1.5;
    }
    body {
      margin: 0;
      padding: 2rem 1rem 3rem;
      background-color: var(--bg-canvas);
      color: var(--ink-primary);
    }
    .container {
      max-width: 1100px;
      margin: 0 auto;
    }
    .header-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-hairline);
      border-radius: 10px;
      padding: 1.5rem;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 1rem 1.5rem;
      margin-bottom: 1.25rem;
    }
    .header-title {
      margin: 0 0 0.35rem;
      font-size: 1.4rem;
      font-weight: 700;
      letter-spacing: -0.01em;
    }
    .meta-line {
      margin: 0.2rem 0;
      color: var(--ink-muted);
      font-size: 0.9rem;
      word-break: break-word;
    }
    .meta-line code {
      font-family: var(--font-mono);
      background: var(--bg-code);
      border: 1px solid var(--border-hairline);
      border-radius: 4px;
      padding: 0.1rem 0.4rem;
      color: var(--ink-primary);
    }
    .score-badge {
      display: inline-flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      min-width: 132px;
      padding: 0.85rem 1.15rem;
      border-radius: 10px;
      border: 1px solid var(--border-strong);
      text-align: center;
    }
    .score-value {
      font-size: 1.6rem;
      font-weight: 800;
      line-height: 1.1;
    }
    .score-grade {
      font-size: 0.82rem;
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      margin-top: 0.25rem;
    }
    .summary-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 0.75rem;
      margin-bottom: 1.5rem;
    }
    .summary-pill-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-hairline);
      border-radius: 8px;
      padding: 0.85rem 1rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
    }
    .summary-count {
      font-family: var(--font-mono);
      font-size: 1.2rem;
      font-weight: 700;
    }
    .pill {
      display: inline-block;
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.05em;
      padding: 0.2rem 0.55rem;
      border-radius: 999px;
      border: 1px solid var(--border-strong);
      text-transform: uppercase;
    }
    .tone-teal {
      color: var(--accent-teal);
      background: var(--accent-teal-bg);
      border-color: var(--accent-teal-border);
    }
    .tone-blue {
      color: var(--accent-blue);
      background: var(--accent-blue-bg);
      border-color: var(--accent-blue-border);
    }
    .tone-amber {
      color: var(--accent-amber);
      background: var(--accent-amber-bg);
      border-color: var(--accent-amber-border);
    }
    .tone-coral {
      color: var(--accent-coral);
      background: var(--accent-coral-bg);
      border-color: var(--accent-coral-border);
    }
    .tone-neutral {
      color: var(--ink-primary);
      background: var(--bg-surface-alt);
      border-color: var(--border-strong);
    }
    .section-heading {
      margin: 0 0 0.85rem;
      font-size: 1.05rem;
      font-weight: 700;
      color: var(--ink-primary);
    }
    .findings-list {
      display: flex;
      flex-direction: column;
      gap: 0.85rem;
    }
    .finding-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-hairline);
      border-radius: 10px;
      padding: 1rem 1.15rem;
    }
    .finding-head {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 0.5rem;
      margin-bottom: 0.55rem;
    }
    .finding-badges {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.45rem;
    }
    .rule-tag, .cat-tag, .location-tag {
      font-family: var(--font-mono);
      font-size: 0.78rem;
      color: var(--ink-muted);
      background: var(--bg-surface-alt);
      border: 1px solid var(--border-hairline);
      border-radius: 6px;
      padding: 0.15rem 0.45rem;
    }
    .finding-title {
      margin: 0 0 0.4rem;
      font-size: 1rem;
      font-weight: 600;
    }
    .finding-detail {
      margin: 0 0 0.6rem;
      color: var(--ink-muted);
      font-size: 0.9rem;
    }
    .finding-snippet {
      margin: 0 0 0.65rem;
      padding: 0.7rem 0.85rem;
      background: var(--bg-code);
      border: 1px solid var(--border-hairline);
      border-radius: 6px;
      overflow-x: auto;
      font-family: var(--font-mono);
      font-size: 0.82rem;
      color: var(--ink-primary);
    }
    .finding-remediation {
      margin: 0;
      padding: 0.55rem 0.75rem;
      background: var(--bg-surface-alt);
      border-left: 3px solid var(--accent-teal);
      border-radius: 4px;
      font-size: 0.88rem;
      color: var(--ink-primary);
    }
    .empty-state {
      background: var(--bg-surface);
      border: 1px solid var(--accent-teal-border);
      border-radius: 10px;
      padding: 1.5rem;
      text-align: center;
    }
    .empty-state p {
      margin: 0.65rem 0 0;
      color: var(--ink-muted);
    }
    .report-footer {
      margin-top: 2rem;
      padding-top: 1rem;
      border-top: 1px solid var(--border-hairline);
      color: var(--ink-muted);
      font-size: 0.8rem;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 0.5rem;
    }
  </style>
</head>
<body>
  <main class="container">
    <section class="header-card">
      <div>
        <h1 class="header-title">AgentGate Security Audit Report</h1>
        <p class="meta-line">Target: <code>${targetDir}</code></p>
        <p class="meta-line">Scanned: ${scannedFiles} file(s) (${skippedFiles} skipped)</p>
      </div>
      <div class="score-badge ${gradeTone}">
        <span class="score-value">${score}/100</span>
        <span class="score-grade">Grade ${escapeHtml(grade)}</span>
      </div>
    </section>

    <section class="summary-grid" aria-label="Severity summary">
      <div class="summary-pill-card">
        <span class="pill tone-coral">Critical</span>
        <span class="summary-count">${Number(summary.critical ?? 0)}</span>
      </div>
      <div class="summary-pill-card">
        <span class="pill tone-amber">High</span>
        <span class="summary-count">${Number(summary.high ?? 0)}</span>
      </div>
      <div class="summary-pill-card">
        <span class="pill tone-blue">Medium</span>
        <span class="summary-count">${Number(summary.medium ?? 0)}</span>
      </div>
      <div class="summary-pill-card">
        <span class="pill tone-teal">Low</span>
        <span class="summary-count">${Number(summary.low ?? 0)}</span>
      </div>
      <div class="summary-pill-card">
        <span class="pill tone-neutral">Total</span>
        <span class="summary-count">${Number(summary.total ?? findings.length)}</span>
      </div>
    </section>

    <section>
      <h2 class="section-heading">Findings (${findings.length})</h2>
      <div class="findings-list">
        ${findingCardsHtml}
      </div>
    </section>

    <footer class="report-footer">
      <span>Generated offline by AgentGate v${version}</span>
      <span>Zero-upload deterministic audit</span>
    </footer>
  </main>
</body>
</html>`;
}
