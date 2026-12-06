/**
 * AgentGate audit report formatters: plain/ANSI text, JSON, and SARIF 2.1.0.
 * Pure Node.js ESM, zero external dependencies.
 */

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
            version: options.version || '0.1.0',
            informationUri: options.informationUri || 'https://github.com/rsalars/agentgate-cli',
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
