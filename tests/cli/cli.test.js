import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const BIN_PATH = path.resolve('bin/vibe-audit.js');

function withTempProject(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-cli-'));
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

test('cli: --list-rules and --version succeed with exit code 0', () => {
  const versionOut = execFileSync(process.execPath, [BIN_PATH, '--version'], { encoding: 'utf8' });
  assert.match(versionOut.trim(), /^\d+\.\d+\.\d+$/);

  const rulesOut = execFileSync(process.execPath, [BIN_PATH, '--list-rules'], { encoding: 'utf8' });
  assert.match(rulesOut, /leaked-secrets/);
  assert.match(rulesOut, /missing-security-headers/);
  assert.match(rulesOut, /unprotected-api-routes/);
  assert.match(rulesOut, /exposed-env-and-sourcemaps/);
  assert.match(rulesOut, /gemini-ai-review/);
});

test('cli: returns exit code 1 on vulnerable project and writes SARIF file', () => {
  const stripe = 'sk_' + 'live_' + '51AbCdEf98a7b6c5d4e3f2AbCdEf';
  withTempProject(
    {
      'src/pay.ts': `export const stripeKey = "${stripe}";\n`,
    },
    (dir) => {
      const sarifOut = path.join(dir, 'report.sarif');
      let exitCode = 0;
      try {
        execFileSync(process.execPath, [BIN_PATH, dir, '--format', 'sarif', '--output', sarifOut], {
          encoding: 'utf8',
          stdio: 'pipe',
        });
      } catch (err) {
        exitCode = err.status;
      }

      assert.equal(exitCode, 1);
      assert.ok(fs.existsSync(sarifOut));
      const parsed = JSON.parse(fs.readFileSync(sarifOut, 'utf8'));
      assert.equal(parsed.runs[0].results.length, 1);
    }
  );
});

test('cli: returns exit code 0 on clean project', () => {
  withTempProject(
    {
      'src/index.ts': 'export const hello = "world";\n',
    },
    (dir) => {
      const out = execFileSync(process.execPath, [BIN_PATH, dir, '--format', 'json'], { encoding: 'utf8' });
      const parsed = JSON.parse(out);
      assert.equal(parsed.summary.counts.total, 0);
      assert.equal(parsed.summary.score, 100);
      assert.equal(parsed.summary.grade, 'A+');
    }
  );
});

test('cli: --fix repairs vercel.json and --format html writes standalone dashboard', () => {
  withTempProject(
    {
      'vercel.json': JSON.stringify({ cleanUrls: true }),
    },
    (dir) => {
      const htmlPath = path.join(dir, 'report.html');
      const out = execFileSync(
        process.execPath,
        [BIN_PATH, dir, '--fix', '--format', 'html', '--output', htmlPath, '--fail-on', 'none'],
        { encoding: 'utf8' }
      );
      assert.match(out, /HTML security report written/);
      assert.ok(fs.existsSync(htmlPath));
      const vercel = JSON.parse(fs.readFileSync(path.join(dir, 'vercel.json'), 'utf8'));
      assert.ok(Array.isArray(vercel.headers) && vercel.headers.length > 0);
    }
  );
});
