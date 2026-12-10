import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createScanContext } from '../../src/core/scanner.js';
import { insecureCookiesAndCorsRule } from '../../src/rules/insecure-cookies-and-cors.js';

function withTempProject(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-cookies-'));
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

test('insecure-cookies-and-cors: flags insecure session cookie and dynamic CORS reflection', () => {
  withTempProject(
    {
      'src/auth.ts': `
export function setAuth(cookies: any, res: any, req: any, token: string) {
  cookies().set('session_token', token, { path: '/' });
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
}
`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = insecureCookiesAndCorsRule.run(ctx);
      assert.equal(findings.length, 2);
      assert.ok(findings.some((f) => f.cwe === 'CWE-614' && f.severity === 'high'));
      assert.ok(findings.some((f) => f.cwe === 'CWE-942' && f.severity === 'high'));
    }
  );
});

test('insecure-cookies-and-cors: passes when HttpOnly, Secure, SameSite and origin allowlist are configured', () => {
  withTempProject(
    {
      'src/auth.ts': `
export function setAuth(cookies: any, token: string) {
  cookies().set('session_token', token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    path: '/',
  });
}
`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = insecureCookiesAndCorsRule.run(ctx);
      assert.equal(findings.length, 0);
    }
  );
});
