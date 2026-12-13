import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_DIR = path.resolve(__dirname, '..', 'web');

test('web/_headers enforces zero-upload CSP and framing protections', () => {
  const headersContent = fs.readFileSync(path.join(WEB_DIR, '_headers'), 'utf8');
  assert.match(headersContent, /connect-src\s+'none'/);
  assert.match(headersContent, /script-src\s+'self'/);
  assert.match(headersContent, /style-src\s+'self'/);
  assert.match(headersContent, /X-Frame-Options:\s*DENY/i);
  assert.match(headersContent, /X-Content-Type-Options:\s*nosniff/i);
});

test('web/index.html and web/404.html have zero external asset tags and zero inline event handlers', () => {
  for (const htmlFile of ['index.html', '404.html']) {
    const html = fs.readFileSync(path.join(WEB_DIR, htmlFile), 'utf8');

    // No external http(s) <script> or <link> asset tags
    const externalScriptTag = /<script\b[^>]*\bsrc\s*=\s*["']https?:\/\//i;
    const externalLinkTag = /<link\b(?![^>]*\brel\s*=\s*["']canonical["'])[^>]*\bhref\s*=\s*["']https?:\/\//i;
    assert.equal(externalScriptTag.test(html), false, `${htmlFile} must not load external scripts`);
    assert.equal(externalLinkTag.test(html), false, `${htmlFile} must not load external stylesheets/assets`);

    // No inline <script> blocks (only external /app.js in index.html)
    const inlineScript = /<script(?![^>]*\bsrc=)[^>]*>/i;
    assert.equal(inlineScript.test(html), false, `${htmlFile} must not contain inline <script> tags`);

    // No inline DOM event handlers (onclick=, onload=, onerror=, etc.)
    const inlineHandler = /<[a-zA-Z0-9-]+\b[^>]*\son[a-z]+\s*=/i;
    assert.equal(inlineHandler.test(html), false, `${htmlFile} must not contain inline on* event handlers`);
  }
});

test('web/app.js avoids innerHTML/DOM sinks, passes node --check, and covers core rule IDs', async () => {
  const appJsPath = path.join(WEB_DIR, 'app.js');
  const appJs = fs.readFileSync(appJsPath, 'utf8');

  assert.equal(/\.innerHTML\b/.test(appJs), false, 'web/app.js must not assign .innerHTML');
  assert.equal(/\.outerHTML\b/.test(appJs), false, 'web/app.js must not assign .outerHTML');
  assert.equal(/\binsertAdjacentHTML\b/.test(appJs), false, 'web/app.js must not call insertAdjacentHTML');
  assert.equal(/\beval\s*\(/.test(appJs), false, 'web/app.js must not call eval()');

  for (const ruleId of ['AG-CRED-001', 'AG-PERM-001', 'AG-MCP-001', 'AG-MCP-002', 'AG-INJ-001', 'AG-GOV-001']) {
    assert.ok(appJs.includes(ruleId), `web/app.js missing rule ID ${ruleId}`);
  }

  // Syntax check via node --check
  await execFileAsync(process.execPath, ['--check', appJsPath]);
});
