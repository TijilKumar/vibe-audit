import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createScanContext, scanProject } from '../../src/core/scanner.js';
import {
  scrubSecretsForAi,
  selectFilesForAiReview,
  batchAiFiles,
  parseGeminiFindings,
  runGeminiReview,
} from '../../src/ai/gemini.js';

async function withTempProject(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-ai-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const abs = path.join(dir, rel);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, content, 'utf8');
    }
    return await fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('gemini-ai: scrubs secrets before sending code and prioritizes api/auth files', () => {
  const stripe = 'sk_' + 'live_' + '51AbCdEf98a7b6c5d4e3f2AbCdEf';
  withTempProject(
    {
      '.env': 'SECRET=123\n',
      'dist/bundle.js': 'var x = 1;',
      'src/utils/math.ts': 'export const add = (a: number, b: number) => a + b;\n',
      'src/app/api/orders/route.ts': `const s = "${stripe}";\nexport async function GET(req: Request) { return Response.json({}); }\n`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const { files: selected, totalEligible } = selectFilesForAiReview(ctx, 10);
      assert.equal(totalEligible, 2);
      assert.equal(selected.length, 2);
      assert.equal(selected[0].file, 'src/app/api/orders/route.ts');
      assert.ok(!selected[0].content.includes(stripe));
      assert.ok(selected[0].content.includes('[REDACTED:'));

      // Verify batchAiFiles splits > 10 files into multiple batches
      const many = Array.from({ length: 14 }, (_, i) => ({ file: `src/f${i}.ts`, content: 'export const x = 1;' }));
      assert.equal(batchAiFiles(many).length, 2);

      const scrubbed = scrubSecretsForAi(`token="${stripe}"`);
      assert.ok(!scrubbed.includes(stripe));
    }
  );
});

test('gemini-ai: parses structured JSON findings and rejects hallucinated file paths', () => {
  const allowed = new Set(['src/app/api/orders/route.ts']);
  const raw = JSON.stringify({
    findings: [
      {
        severity: 'high',
        file: 'src/app/api/orders/route.ts',
        line: 5,
        title: 'IDOR in order lookup',
        impact: 'Any authenticated user can read another user order.',
        recommendation: 'Scope query by session.user.id.',
        cwe: 'CWE-639',
      },
      {
        severity: 'critical',
        file: 'src/nonexistent/hallucinated.ts',
        line: 1,
        title: 'Fake finding',
      },
    ],
  });

  const findings = parseGeminiFindings(raw, allowed);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'gemini-ai-review');
  assert.equal(findings[0].severity, 'high');
  assert.equal(findings[0].cwe, 'CWE-639');
  assert.match(findings[0].message, /\[Gemini AI\] IDOR in order lookup/);
});

test('gemini-ai: works in direct mode and proxy mode via mocked fetch and integrates into scanProject', async () => {
  let capturedUrl = '';
  let capturedHeaders = {};
  const mockFetch = async (url, init) => {
    capturedUrl = String(url);
    capturedHeaders = init.headers;
    return new Response(
      JSON.stringify({
        candidates: [
          {
            content: {
              parts: [
                {
                  text: JSON.stringify({
                    findings: [
                      {
                        severity: 'high',
                        file: 'src/app/api/orders/route.ts',
                        line: 4,
                        title: 'Missing ownership check (IDOR)',
                        impact: 'Authenticated users can read arbitrary orders.',
                        recommendation: 'Filter by userId === session.user.id.',
                        cwe: 'CWE-639',
                      },
                    ],
                  }),
                },
              ],
            },
          },
        ],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  await withTempProject(
    {
      'src/app/api/orders/route.ts': `
import { getServerSession } from 'next-auth';
export async function GET(req: Request) {
  const session = await getServerSession();
  const id = new URL(req.url).searchParams.get('id');
  return Response.json({ id, session });
}
`,
    },
    async (dir) => {
      const scanRes = await scanProject(dir, {
        ai: true,
        aiKey: 'fake-test-gemini-key',
        fetchImpl: mockFetch,
      });

      assert.ok(capturedUrl.includes('generativelanguage.googleapis.com'));
      assert.equal(capturedHeaders['x-goog-api-key'], 'fake-test-gemini-key');
      assert.equal(scanRes.ai.enabled, true);
      assert.equal(scanRes.ai.filesAnalyzed, 1);
      assert.ok(scanRes.rulesRun.includes('gemini-ai-review'));
      assert.ok(scanRes.findings.some((f) => f.ruleId === 'gemini-ai-review' && f.cwe === 'CWE-639'));

      // Also test proxy mode (no apiKey exposed on client)
      const ctx = createScanContext(dir);
      const proxyRes = await runGeminiReview(ctx, {
        proxyUrl: 'https://proxy.example.workers.dev',
        fetchImpl: async (url) => {
          assert.equal(url, 'https://proxy.example.workers.dev');
          return new Response(
            JSON.stringify({
              model: 'gemini-flash-latest',
              rawText: JSON.stringify({ findings: [] }),
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        },
      });
      assert.equal(proxyRes.mode, 'proxy');
      assert.equal(proxyRes.findings.length, 0);

      // Verify automatic retry on transient 503
      let attempts = 0;
      const retryRes = await runGeminiReview(ctx, {
        proxyUrl: 'https://proxy.example.workers.dev',
        fetchImpl: async () => {
          attempts++;
          if (attempts === 1) {
            return new Response(JSON.stringify({ error: 'Upstream Gemini error (503)' }), { status: 502 });
          }
          return new Response(
            JSON.stringify({ model: 'gemini-flash-latest', rawText: '{"findings":[]}' }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        },
      });
      assert.equal(attempts, 2);
      assert.equal(retryRes.findings.length, 0);
    }
  );
});
