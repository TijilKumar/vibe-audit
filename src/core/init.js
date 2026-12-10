import fs from 'node:fs';
import path from 'node:path';

const STARTER_CONFIG = {
  failOn: 'high',
  severity: 'info',
  excludeRules: [],
  ignore: ['examples/**', 'fixtures/**'],
  ai: false,
  aiModel: 'gemini-flash-lite-latest',
  aiMaxFiles: 100,
};

const STARTER_IGNORE = `# vibe-audit ignore patterns
coverage/**
`;

/**
 * Initialize .vibeauditrc.json and .vibeauditignore in targetDir.
 * @param {string} targetDir
 * @returns {{ created: string[], skipped: string[] }}
 */
export function initProjectConfig(targetDir) {
  const rootDir = path.resolve(targetDir);
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new Error(`Target directory does not exist: ${rootDir}`);
  }

  const created = [];
  const skipped = [];

  const rcPath = path.join(rootDir, '.vibeauditrc.json');
  if (!fs.existsSync(rcPath)) {
    fs.writeFileSync(rcPath, `${JSON.stringify(STARTER_CONFIG, null, 2)}\n`, 'utf8');
    created.push('.vibeauditrc.json');
  } else {
    skipped.push('.vibeauditrc.json');
  }

  const ignorePath = path.join(rootDir, '.vibeauditignore');
  if (!fs.existsSync(ignorePath)) {
    fs.writeFileSync(ignorePath, STARTER_IGNORE, 'utf8');
    created.push('.vibeauditignore');
  } else {
    skipped.push('.vibeauditignore');
  }

  return { created, skipped };
}
