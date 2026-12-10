import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createScanContext } from '../../src/core/scanner.js';
import { dangerousCodeExecutionRule } from '../../src/rules/dangerous-code-execution.js';

function withTempProject(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-exec-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const abs = path.join(dir, rel);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, content, 'utf8');
    }
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('dangerous-code-execution: detects eval, exec injection, unsanitized dangerouslySetInnerHTML, TLS bypass, and open redirect', () => {
  withTempProject(
    {
      'src/danger.tsx': `
import { execSync } from 'node:child_process';
export function run(cmd: string, userHtml: string, req: any, res: any) {
  eval(cmd);
  execSync(\`ls \${cmd}\`);
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  res.redirect(req.query.next);
  return <div dangerouslySetInnerHTML={{ __html: userHtml }} />;
}
`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = dangerousCodeExecutionRule.run(ctx);
      assert.equal(findings.length, 5);
      assert.ok(findings.some((f) => f.cwe === 'CWE-95'));
      assert.ok(findings.some((f) => f.cwe === 'CWE-78' && f.severity === 'critical'));
      assert.ok(findings.some((f) => f.cwe === 'CWE-79'));
      assert.ok(findings.some((f) => f.cwe === 'CWE-295'));
      assert.ok(findings.some((f) => f.cwe === 'CWE-601'));
    }
  );
});

test('dangerous-code-execution: allows DOMPurify-sanitized HTML and safe redirects', () => {
  withTempProject(
    {
      'src/safe.tsx': `
import DOMPurify from 'dompurify';
export function Safe({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = dangerousCodeExecutionRule.run(ctx);
      assert.equal(findings.length, 0);
    }
  );
});
