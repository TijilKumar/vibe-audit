import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createScanContext } from '../../src/core/scanner.js';
import { exposedEnvAndSourcemapsRule } from '../../src/rules/exposed-env-and-sourcemaps.js';

function withTempProject(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-env-'));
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

test('exposed-env-and-sourcemaps: flags .env in public/, shipped .map files, and productionBrowserSourceMaps', () => {
  withTempProject(
    {
      'public/.env': 'SECRET=123\n',
      'dist/assets/index.js.map': '{"version":3,"sources":["src/app.ts"]}',
      'next.config.mjs': 'export default { productionBrowserSourceMaps: true };\n',
      'vite.config.ts': 'export default { build: { sourcemap: true } };\n',
    },
    (dir) => {
      const ctx = createScanContext(dir);
      const findings = exposedEnvAndSourcemapsRule.run(ctx);
      assert.equal(findings.length, 4);
      assert.ok(findings.some((f) => f.file === 'public/.env' && f.severity === 'critical'));
      assert.ok(findings.some((f) => f.file === 'dist/assets/index.js.map' && f.severity === 'high'));
      assert.ok(findings.some((f) => f.file === 'next.config.mjs' && f.severity === 'high'));
      assert.ok(findings.some((f) => f.file === 'vite.config.ts' && f.severity === 'medium'));
    }
  );
});

test('exposed-env-and-sourcemaps: detects git-tracked .env and .env.local missing from .gitignore', () => {
  withTempProject(
    {
      '.gitignore': 'node_modules/\n.env\n',
      '.env': 'PORT=3000\n',
      '.env.local': 'DB=secret\n',
      '.env.example': 'DB=changeme\n',
    },
    (dir) => {
      execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
      execFileSync('git', ['add', '-f', '.env'], { cwd: dir, stdio: 'ignore' });

      const ctx = createScanContext(dir);
      const findings = exposedEnvAndSourcemapsRule.run(ctx);
      assert.equal(findings.length, 2);
      assert.ok(findings.some((f) => f.file === '.env' && f.severity === 'critical' && f.message.includes('tracked in Git')));
      assert.ok(findings.some((f) => f.file === '.env.local' && f.severity === 'high' && f.message.includes('.gitignore')));
    }
  );
});

test('exposed-env-and-sourcemaps: allows hidden sourcemaps and properly ignored .env files', () => {
  withTempProject(
    {
      '.gitignore': '.env*\n!.env.example\n',
      '.env.local': 'DB=secret\n',
      'vite.config.ts': "export default { build: { sourcemap: 'hidden' } };\n",
    },
    (dir) => {
      execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
      const ctx = createScanContext(dir);
      const findings = exposedEnvAndSourcemapsRule.run(ctx);
      assert.equal(findings.length, 0);
    }
  );
});
