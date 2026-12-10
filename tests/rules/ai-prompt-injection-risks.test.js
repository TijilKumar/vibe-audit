import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createScanContext } from '../../src/core/scanner.js';
import { aiPromptInjectionRisksRule } from '../../src/rules/ai-prompt-injection-risks.js';

function withTempProject(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-prompt-'));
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

test('ai-prompt-injection-risks: flags system prompt interpolation and unbounded AI route', () => {
  withTempProject(
    {
      'src/app/api/chat/route.ts': `
export async function POST(req: Request) {
  const { userPrompt } = await req.json();
  return generateText({
    model: 'gemini-flash-lite-latest',
    messages: [{ role: 'system', content: \`You are helpful. User context: \${userPrompt}\` }],
  });
}
`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = aiPromptInjectionRisksRule.run(ctx);
      assert.equal(findings.length, 2);
      assert.ok(findings.some((f) => f.cwe === 'CWE-77' && f.severity === 'high'));
      assert.ok(findings.some((f) => f.cwe === 'CWE-770' && f.severity === 'medium'));
    }
  );
});

test('ai-prompt-injection-risks: passes when system prompt is static and rateLimit + maxTokens are present', () => {
  withTempProject(
    {
      'src/app/api/chat/route.ts': `
export async function POST(req: Request) {
  await rateLimit(req);
  const { userPrompt } = await req.json();
  return generateText({
    model: 'gemini-flash-lite-latest',
    maxTokens: 1024,
    messages: [
      { role: 'system', content: 'You are a concise security assistant.' },
      { role: 'user', content: userPrompt },
    ],
  });
}
`,
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = aiPromptInjectionRisksRule.run(ctx);
      assert.equal(findings.length, 0);
    }
  );
});
