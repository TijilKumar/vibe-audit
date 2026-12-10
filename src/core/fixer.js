import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_SECURITY_HEADERS = [
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
];

const NEXT_CONFIG_FILES = [
  'next.config.ts',
  'next.config.mts',
  'next.config.mjs',
  'next.config.js',
  'next.config.cjs',
];

/**
 * Apply safe, deterministic remediations for mechanical misconfigurations.
 * @param {string} rootDir
 * @param {import('./types.js').Finding[]} findings
 * @param {{ dryRun?: boolean }} [options]
 * @returns {{ applied: Array<{ file: string, action: string }>, dryRun: boolean }}
 */
export function applyAutoFixes(rootDir, findings, options = {}) {
  const dryRun = Boolean(options.dryRun);
  /** @type {Array<{ file: string, action: string }>} */
  const applied = [];

  // 1. Fix missing .env* rules in .gitignore
  const needsGitignoreEnvFix = findings.some(
    (f) => f.ruleId === 'exposed-env-and-sourcemaps' && f.message.includes('not ignored in `.gitignore`')
  );
  if (needsGitignoreEnvFix) {
    const gitignorePath = path.join(rootDir, '.gitignore');
    const existing = fs.existsSync(gitignorePath) ? fs.readFileSync(gitignorePath, 'utf8') : '';
    const hasEnvWildcard = /^\s*\.env\*\s*$/m.test(existing);
    if (!hasEnvWildcard) {
      const addition = `${existing && !existing.endsWith('\n') ? '\n' : ''}\n# Environment files (added by vibe-audit --fix)\n.env*\n!.env.example\n`;
      if (!dryRun) {
        fs.writeFileSync(gitignorePath, `${existing}${addition}`, 'utf8');
      }
      applied.push({
        file: '.gitignore',
        action: 'Added `.env*` and `!.env.example` to `.gitignore`',
      });
    }
  }

  // 2. Fix missing security headers in vercel.json (also works when next.config.* is present alongside vercel.json)
  const needsVercelHeadersFix =
    fs.existsSync(path.join(rootDir, 'vercel.json')) &&
    findings.some(
      (f) => f.ruleId === 'missing-security-headers' && !f.message.includes('Invalid JSON')
    );
  if (needsVercelHeadersFix) {
    const vercelPath = path.join(rootDir, 'vercel.json');
    if (fs.existsSync(vercelPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(vercelPath, 'utf8'));
        if (!Array.isArray(parsed.headers)) {
          parsed.headers = [];
        }
        let globalRule = parsed.headers.find((b) => b?.source === '/(.*)' || b?.source === '/:path*');
        if (!globalRule) {
          globalRule = { source: '/(.*)', headers: [] };
          parsed.headers.push(globalRule);
        }
        if (!Array.isArray(globalRule.headers)) {
          globalRule.headers = [];
        }

        const existingKeys = new Set(
          parsed.headers.flatMap((b) => (Array.isArray(b?.headers) ? b.headers : [])).map((h) => String(h?.key || '').toLowerCase())
        );

        const addedKeys = [];
        for (const h of DEFAULT_SECURITY_HEADERS) {
          if (!existingKeys.has(h.key.toLowerCase())) {
            globalRule.headers.push({ key: h.key, value: h.value });
            addedKeys.push(h.key);
          }
        }

        if (addedKeys.length > 0) {
          if (!dryRun) {
            fs.writeFileSync(vercelPath, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
          }
          applied.push({
            file: 'vercel.json',
            action: `Added security headers (${addedKeys.join(', ')})`,
          });
        }
      } catch {
        // Skip unparseable JSON
      }
    }
  }

  // 3. Disable productionBrowserSourceMaps: true in next.config.*
  const needsNextMapFix = findings.some(
    (f) => f.ruleId === 'exposed-env-and-sourcemaps' && f.message.includes('productionBrowserSourceMaps: true')
  );
  if (needsNextMapFix) {
    for (const cfg of NEXT_CONFIG_FILES) {
      const cfgPath = path.join(rootDir, cfg);
      if (!fs.existsSync(cfgPath)) continue;
      const content = fs.readFileSync(cfgPath, 'utf8');
      const replaced = content.replace(/productionBrowserSourceMaps\s*:\s*true\b/g, 'productionBrowserSourceMaps: false');
      if (replaced !== content) {
        if (!dryRun) {
          fs.writeFileSync(cfgPath, replaced, 'utf8');
        }
        applied.push({
          file: cfg,
          action: 'Set `productionBrowserSourceMaps: false`',
        });
      }
    }
  }

  return { applied, dryRun };
}
