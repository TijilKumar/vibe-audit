import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createScanContext } from '../../src/core/scanner.js';
import { supabaseRlsAndSqlRisksRule } from '../../src/rules/supabase-rls-and-sql-risks.js';

function withTempProject(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-sql-'));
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

test('supabase-rls-and-sql-risks: flags table without RLS, permissive policy, and raw SQL injection', () => {
  withTempProject(
    {
      'supabase/migrations/001_init.sql': `
CREATE TABLE public.orders (id uuid primary key, total int);
CREATE TABLE public.profiles (id uuid primary key);
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY "open write" ON public.profiles FOR ALL USING (true);
`,
      'src/db/queries.ts': `
export async function getUser(pool: any, email: string) {
  return pool.query(\`SELECT * FROM users WHERE email = '\${email}'\`);
}
export async function unsafePrisma(prisma: any, q: string) {
  return prisma.$queryRawUnsafe(q);
}
`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = supabaseRlsAndSqlRisksRule.run(ctx);
      assert.equal(findings.length, 4);
      assert.ok(findings.some((f) => f.message.includes('public.orders') && f.severity === 'critical'));
      assert.ok(findings.some((f) => f.message.includes('open write') && f.severity === 'high'));
      assert.ok(findings.some((f) => f.message.includes('.query()') && f.severity === 'critical'));
      assert.ok(findings.some((f) => f.message.includes('$queryRawUnsafe')));
    }
  );
});

test('supabase-rls-and-sql-risks: passes when RLS is enabled with auth.uid() policy and parameterized queries', () => {
  withTempProject(
    {
      'supabase/migrations/001_init.sql': `
CREATE TABLE public.notes (id uuid primary key, user_id uuid);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY "owner" ON public.notes FOR ALL USING (auth.uid() = user_id);
`,
      'src/db/queries.ts': `
export async function getNote(pool: any, id: string) {
  return pool.query('SELECT * FROM notes WHERE id = $1', [id]);
}
`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = supabaseRlsAndSqlRisksRule.run(ctx);
      assert.equal(findings.length, 0);
    }
  );
});
