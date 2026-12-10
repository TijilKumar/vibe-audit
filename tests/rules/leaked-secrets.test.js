import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createScanContext } from '../../src/core/scanner.js';
import { leakedSecretsRule } from '../../src/rules/leaked-secrets.js';

function withTempProject(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-secrets-'));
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

function makeFakeJwt(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.fakeSignature1234567890`;
}

test('leaked-secrets: detects Supabase service_role JWT in src/ and dist/ while ignoring anon JWT', () => {
  const serviceJwt = makeFakeJwt({ iss: 'supabase', role: 'service_role', iat: 1700000000 });
  const anonJwt = makeFakeJwt({ iss: 'supabase', role: 'anon', iat: 1700000000 });

  withTempProject(
    {
      'src/supabase.ts': `export const anon = "${anonJwt}";\nexport const admin = "${serviceJwt}";\n`,
      'dist/bundle.js': `var k="${serviceJwt}";`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = leakedSecretsRule.run(ctx);
      assert.equal(findings.length, 2);
      assert.ok(findings.every((f) => f.severity === 'critical'));
      assert.ok(findings.some((f) => f.file === 'src/supabase.ts' && f.message.includes('service_role')));
      assert.ok(findings.some((f) => f.file === 'dist/bundle.js' && f.message.includes('build output')));
      // Ensure raw JWT is never leaked in snippet
      assert.ok(findings.every((f) => !f.snippet.includes(serviceJwt)));
    }
  );
});

test('leaked-secrets: detects OpenAI, Stripe live, AWS, and NEXT_PUBLIC_ secret leaks', () => {
  const openai = 'sk-' + 'proj-' + 'AbCdEf98a7b6c5d4e3f2AbCdEf';
  const stripe = 'sk_' + 'live_' + '51AbCdEf98a7b6c5d4e3f2AbCdEf';
  const aws = 'AKIA' + '9Q7W8E2R4T6Y8U1I';

  withTempProject(
    {
      'src/ai.ts': `const key = "${openai}";\nconst s = "${stripe}";\n`,
      'dist/app.js': `const aws = "${aws}";\n`,
      '.env.local': `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=supersecretvalue98765\nOPENAI_API_KEY=${openai}\n`,
      '.env.example': `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=your_key_here\n`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = leakedSecretsRule.run(ctx);
      assert.equal(findings.length, 4);
      assert.ok(findings.some((f) => f.file === '.env.local' && f.message.includes('NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY')));
      // Normal server OPENAI_API_KEY in .env.local should not be flagged by leaked-secrets
      assert.equal(findings.filter((f) => f.file === '.env.local').length, 1);
      // .env.example must be ignored
      assert.equal(findings.filter((f) => f.file === '.env.example').length, 0);
    }
  );
});

test('leaked-secrets: ignores obvious placeholder values', () => {
  withTempProject(
    {
      'src/config.ts': `export const key = "sk-proj-your_example_placeholder_key_here";\nexport const sr = "SUPABASE_SERVICE_ROLE_KEY";\n`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = leakedSecretsRule.run(ctx);
      assert.equal(findings.length, 0);
    }
  );
});
