#!/usr/bin/env node
/**
 * Daily commit helper: scaffold a new security rule + unit test in seconds.
 * Usage: npm run new-rule <kebab-case-rule-id>
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const rawId = process.argv[2];

if (!rawId || !/^[a-z][a-z0-9-]{2,48}$/.test(rawId)) {
  console.error('Usage: npm run new-rule <kebab-case-rule-id>');
  console.error('Example: npm run new-rule insecure-cookies');
  process.exit(1);
}

const camelName = `${rawId.replace(/-([a-z0-9])/g, (_, ch) => ch.toUpperCase())}Rule`;
const titleName = rawId
  .split('-')
  .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
  .join(' ');

const rulePath = path.join(rootDir, 'src', 'rules', `${rawId}.js`);
const testPath = path.join(rootDir, 'tests', 'rules', `${rawId}.test.js`);

if (fs.existsSync(rulePath) || fs.existsSync(testPath)) {
  console.error(`Rule or test already exists for "${rawId}".`);
  process.exit(1);
}

const ruleTemplate = `const RULE_ID = '${rawId}';
const RULE_NAME = '${titleName}';

/** @type {import('../core/types.js').Rule} */
export const ${camelName} = {
  id: RULE_ID,
  name: RULE_NAME,
  description: 'TODO: Describe what security issue ${rawId} detects.',
  defaultSeverity: 'medium',
  tags: ['security'],

  run(ctx) {
    /** @type {import('../core/types.js').Finding[]} */
    const findings = [];

    for (const relPath of ctx.files) {
      const content = ctx.readText(relPath);
      if (!content) continue;
      // TODO: Implement detection logic and push Finding objects
    }

    return findings;
  },
};
`;

const testTemplate = `import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createScanContext } from '../../src/core/scanner.js';
import { ${camelName} } from '../../src/rules/${rawId}.js';

function withTempProject(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibe-audit-${rawId}-'));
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

test('${rawId}: flags vulnerable pattern', () => {
  withTempProject({ 'src/index.js': '// TODO: add vulnerable fixture\n' }, (dir) => {
    const ctx = createScanContext(dir);
    const findings = ${camelName}.run(ctx);
    assert.ok(Array.isArray(findings));
  });
});
`;

fs.writeFileSync(rulePath, ruleTemplate, 'utf8');
fs.writeFileSync(testPath, testTemplate, 'utf8');

console.log(`Created rule: src/rules/${rawId}.js`);
console.log(`Created test: tests/rules/${rawId}.test.js`);
console.log(`Next: export & register ${camelName} in src/rules/index.js, implement logic, and run \`npm test\`.`);
