import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createScanContext } from '../../src/core/scanner.js';
import { unprotectedApiRoutesRule } from '../../src/rules/unprotected-api-routes.js';

function withTempProject(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-routes-'));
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

test('unprotected-api-routes: flags unauthenticated POST route and unverified webhook', () => {
  withTempProject(
    {
      'src/app/api/users/route.ts': `
export async function POST(req: Request) {
  const body = await req.json();
  return Response.json({ ok: true, body });
}
`,
      'src/app/api/webhooks/stripe/route.ts': `
export async function POST(req: Request) {
  const event = await req.json();
  return Response.json({ received: event.type });
}
`,
      'src/app/api/health/route.ts': `
export async function GET() {
  return Response.json({ ok: true });
}
`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = unprotectedApiRoutesRule.run(ctx);
      assert.equal(findings.length, 2);
      assert.ok(findings.some((f) => f.file === 'src/app/api/users/route.ts' && f.severity === 'high'));
      assert.ok(findings.some((f) => f.file === 'src/app/api/webhooks/stripe/route.ts' && f.message.includes('signature verification')));
      // /api/health is intentionally exempt
      assert.equal(findings.filter((f) => f.file.includes('health')).length, 0);
    }
  );
});

test('unprotected-api-routes: flags cookie-authenticated POST without CSRF/Origin check, passes when Origin is checked', () => {
  withTempProject(
    {
      'app/api/billing/route.ts': `
import { getServerSession } from 'next-auth';
export async function POST(req: Request) {
  const session = await getServerSession();
  if (!session) return new Response('Unauthorized', { status: 401 });
  return Response.json({ upgraded: true });
}
`,
      'app/api/profile/route.ts': `
import { getServerSession } from 'next-auth';
export async function POST(req: Request) {
  const origin = req.headers.get('origin');
  if (origin !== 'https://myapp.com') return new Response('Forbidden', { status: 403 });
  const session = await getServerSession();
  if (!session) return new Response('Unauthorized', { status: 401 });
  return Response.json({ updated: true });
}
`,
      'app/api/bearer-action/route.ts': `
export async function POST(req: Request) {
  const auth = req.headers.get('authorization');
  if (!auth) return new Response('Unauthorized', { status: 401 });
  return Response.json({ ok: true });
}
`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = unprotectedApiRoutesRule.run(ctx);
      assert.equal(findings.length, 1);
      assert.equal(findings[0].file, 'app/api/billing/route.ts');
      assert.equal(findings[0].severity, 'medium');
      assert.match(findings[0].message, /Origin\/CSRF/);
    }
  );
});

test('unprotected-api-routes: recognizes custom session helpers and auth/public lifecycle endpoints', () => {
  withTempProject(
    {
      'api/_handlers/messages/index.ts': `
export default async function handler(req: any, res: any) {
  const session = await requireSession(req);
  if (!session) return res.status(401).json({ error: 'Unauthorized' });
  if (req.method === 'POST') return res.json({ ok: true });
  return res.json([]);
}
`,
      'api/_handlers/auth/signup.ts': `
export default async function handler(req: any, res: any) {
  return res.json({ created: true });
}
`,
      'api/_handlers/push/vapid-key.ts': `
export default async function handler(req: any, res: any) {
  return res.json({ publicKey: 'pk' });
}
`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = unprotectedApiRoutesRule.run(ctx);
      assert.equal(findings.length, 0);
    }
  );
});
