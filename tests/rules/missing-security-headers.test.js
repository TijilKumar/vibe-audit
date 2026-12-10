import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createScanContext } from '../../src/core/scanner.js';
import { missingSecurityHeadersRule } from '../../src/rules/missing-security-headers.js';

function withTempProject(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-headers-'));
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

test('missing-security-headers: flags vercel.json with no headers block', () => {
  withTempProject(
    {
      'vercel.json': JSON.stringify({ cleanUrls: true }, null, 2),
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = missingSecurityHeadersRule.run(ctx);
      assert.equal(findings.length, 1);
      assert.equal(findings[0].severity, 'high');
      assert.match(findings[0].message, /No HTTP security headers/);
    }
  );
});

test('missing-security-headers: flags missing individual headers and wildcard CORS in vercel.json', () => {
  withTempProject(
    {
      'vercel.json': JSON.stringify({
        headers: [
          {
            source: '/api/(.*)',
            headers: [
              { key: 'Access-Control-Allow-Origin', value: '*' },
              { key: 'Access-Control-Allow-Credentials', value: 'true' },
              { key: 'X-Content-Type-Options', value: 'nosniff' },
            ],
          },
        ],
      }),
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = missingSecurityHeadersRule.run(ctx);
      assert.ok(findings.some((f) => f.severity === 'high' && f.message.includes('Wildcard CORS')));
      assert.ok(findings.some((f) => f.message.includes('X-Frame-Options')));
      assert.ok(findings.some((f) => f.message.includes('Strict-Transport-Security')));
      assert.ok(!findings.some((f) => f.message.includes('X-Content-Type-Options')));
    }
  );
});

test('missing-security-headers: passes cleanly when all recommended headers are set in next.config.mjs', () => {
  withTempProject(
    {
      'package.json': JSON.stringify({ dependencies: { next: '15.0.0' } }),
      'next.config.mjs': `
export default {
  poweredByHeader: false,
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Strict-Transport-Security', value: 'max-age=63072000' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'Content-Security-Policy', value: "default-src 'self'; frame-ancestors 'none'" },
        ],
      },
    ];
  },
};
`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = missingSecurityHeadersRule.run(ctx);
      assert.equal(findings.length, 0);
    }
  );
});
