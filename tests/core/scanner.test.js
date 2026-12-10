import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanProject } from '../../src/core/scanner.js';
import { applyAutoFixes } from '../../src/core/fixer.js';
import { initProjectConfig } from '../../src/core/init.js';
import { ALL_RULES } from '../../src/rules/index.js';
import { formatJson } from '../../src/formatters/json.js';
import { formatSarif } from '../../src/formatters/sarif.js';
import { formatPretty } from '../../src/formatters/pretty.js';
import { formatHtml } from '../../src/formatters/html.js';
import { formatMarkdown } from '../../src/formatters/markdown.js';

async function withTempProject(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-core-'));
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

test('scanner: registry matches rule files on disk (1 rule = 1 test convention)', () => {
  const rulesDir = path.resolve('src/rules');
  const ruleFiles = fs
    .readdirSync(rulesDir)
    .filter((f) => f.endsWith('.js') && f !== 'index.js');

  assert.equal(ALL_RULES.length, ruleFiles.length);

  for (const rule of ALL_RULES) {
    assert.ok(fs.existsSync(path.resolve(`tests/rules/${rule.id}.test.js`)), `Missing unit test for rule ${rule.id}`);
  }
});

test('scanner: supports inline vibe-audit-ignore and .vibeauditignore', async () => {
  const openai = 'sk-' + 'proj-' + 'AbCdEf98a7b6c5d4e3f2AbCdEf';
  await withTempProject(
    {
      '.vibeauditignore': 'ignored-dir/**\n',
      'ignored-dir/secret.ts': `export const k = "${openai}";\n`,
      'src/demo.ts': `// vibe-audit-ignore leaked-secrets\nexport const demo = "${openai}";\n`,
    },
    async (dir) => {
      const res = await scanProject(dir);
      assert.equal(res.findings.length, 0);
      assert.equal(res.score, 100);
      assert.equal(res.shouldFail, false);
    }
  );
});

test('formatters: produces valid JSON, SARIF v2.1.0, and pretty output', async () => {
  await withTempProject(
    {
      'vercel.json': JSON.stringify({ cleanUrls: true }),
      'src/app/api/admin/route.ts': 'export async function DELETE() { return Response.json({ deleted: true }); }\n',
    },
    async (dir) => {
      const res = await scanProject(dir, { failOn: 'high' });
      assert.equal(res.shouldFail, true);
      assert.ok(res.score < 100);

      const jsonObj = JSON.parse(formatJson(res));
      assert.equal(jsonObj.tool.name, 'vibe-audit');
      assert.equal(jsonObj.summary.counts.total, res.findings.length);

      const sarifObj = JSON.parse(formatSarif(res));
      assert.equal(sarifObj.version, '2.1.0');
      assert.equal(sarifObj.runs[0].results.length, res.findings.length);
      assert.equal(sarifObj.runs[0].tool.driver.rules.length, res.rulesRun.length);

      const pretty = formatPretty(res, { color: false });
      assert.match(pretty, /vibe-audit/);
      assert.match(pretty, /FAIL/);

      const html = formatHtml(res);
      assert.match(html, /<!DOCTYPE html>/);
      assert.match(html, /vibe-audit/);

      const md = formatMarkdown(res);
      assert.match(md, /vibe-audit Security Report/);
      assert.match(md, /Grade:/);
    }
  );
});

test('fixer & config: applyAutoFixes repairs vercel.json, .gitignore, next.config and respects .vibeauditrc.json', async () => {
  await withTempProject(
    {
      '.vibeauditrc.json': JSON.stringify({ failOn: 'critical', excludeRules: ['unprotected-api-routes'] }),
      '.gitignore': 'node_modules/\n',
      '.env.local': 'SECRET=abc\n',
      'vercel.json': JSON.stringify({ cleanUrls: true }),
      'next.config.mjs': 'export default { productionBrowserSourceMaps: true };\n',
      'src/app/api/open/route.ts': 'export async function POST() { return Response.json({ ok: true }); }\n',
    },
    async (dir) => {
      // Simulate git repo without tracking .env.local
      const { execFileSync } = await import('node:child_process');
      execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });

      const initial = await scanProject(dir);
      // unprotected-api-routes excluded via .vibeauditrc.json
      assert.ok(!initial.findings.some((f) => f.ruleId === 'unprotected-api-routes'));

      const dry = applyAutoFixes(dir, initial.findings, { dryRun: true });
      assert.equal(dry.applied.length, 3);

      const applied = applyAutoFixes(dir, initial.findings, { dryRun: false });
      assert.equal(applied.applied.length, 3);

      const after = await scanProject(dir);
      assert.ok(!after.findings.some((f) => f.message.includes('not ignored in `.gitignore`')));
      assert.ok(!after.findings.some((f) => f.message.includes('productionBrowserSourceMaps: true')));
    }
  );
});

test('init: creates starter .vibeauditrc.json and .vibeauditignore idempotently', () => {
  withTempProject({}, (dir) => {
    const first = initProjectConfig(dir);
    assert.deepEqual(first.created.sort(), ['.vibeauditignore', '.vibeauditrc.json']);
    const second = initProjectConfig(dir);
    assert.equal(second.created.length, 0);
    assert.deepEqual(second.skipped.sort(), ['.vibeauditignore', '.vibeauditrc.json']);
  });
});
