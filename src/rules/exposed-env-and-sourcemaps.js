import path from 'node:path';

const RULE_ID = 'exposed-env-and-sourcemaps';
const RULE_NAME = 'Dangerously Exposed .env or Source Maps';

const ENV_EXAMPLE_RE = /\.(?:example|sample|template|dist|schema)$/i;
const PUBLIC_OR_BUILD_DIR_RE = /^(?:public|dist|build|out|\.next|static|www)\//i;
const SOURCE_MAP_EXT_RE = /\.(?:js|mjs|cjs|css|ts)\.map$/i;

const NEXT_CONFIG_FILES = [
  'next.config.ts',
  'next.config.mts',
  'next.config.mjs',
  'next.config.js',
  'next.config.cjs',
];

const BUNDLER_CONFIG_RE = /^(?:vite|tsup|rollup|esbuild|astro)\.config\.(?:t|j|mt|mj|ct|cj)s$/i;

/**
 * Parse .gitignore into simple rules to verify if an .env filename is ignored.
 * @param {string | null} gitignoreContent
 * @param {string} envRelPath
 * @returns {boolean}
 */
function isEnvCoveredByGitignore(gitignoreContent, envRelPath) {
  if (!gitignoreContent) return false;
  const base = path.posix.basename(envRelPath);
  const lines = gitignoreContent.split(/\r?\n/);

  let ignored = false;
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;

    const negated = line.startsWith('!');
    const pat = (negated ? line.slice(1) : line).replace(/^\/+/, '');
    if (!pat) continue;

    let matches = false;
    if (pat === base || pat === envRelPath) {
      matches = true;
    } else if (pat === '.env*' || pat === '**/.env*') {
      matches = base.startsWith('.env');
    } else if (pat === '.env.*' || pat === '**/.env.*') {
      matches = base.startsWith('.env.');
    } else if (pat === '.env.*.local') {
      matches = /^\.env\.[^.]+\.local$/.test(base);
    } else if (pat === '*.env') {
      matches = base.endsWith('.env');
    }

    if (matches) {
      ignored = !negated;
    }
  }
  return ignored;
}

/**
 * Find 1-based line number of a regex match.
 * @param {string} content
 * @param {RegExp} re
 * @returns {number}
 */
function findLine(content, re) {
  const idx = content.search(re);
  if (idx <= 0) return 1;
  return content.slice(0, idx).split('\n').length;
}

/** @type {import('../core/types.js').Rule} */
export const exposedEnvAndSourcemapsRule = {
  id: RULE_ID,
  name: RULE_NAME,
  description: 'Detects exposed .env files (tracked in git, missing from .gitignore, or inside dist/public) and publicly exposed source maps.',
  defaultSeverity: 'high',
  tags: ['env', 'gitignore', 'sourcemaps', 'exposure'],

  run(ctx) {
    /** @type {import('../core/types.js').Finding[]} */
    const findings = [];
    const gitignoreContent = ctx.readText('.gitignore');

    // 1. Inspect .env* files across the project
    for (const relPath of ctx.files) {
      const base = path.posix.basename(relPath);
      if (!/^\.env(?:\..+)?$/i.test(base)) continue;
      if (ENV_EXAMPLE_RE.test(base)) continue;

      if (PUBLIC_OR_BUILD_DIR_RE.test(relPath)) {
        findings.push({
          ruleId: RULE_ID,
          ruleName: RULE_NAME,
          severity: 'critical',
          message: `Environment file \`${relPath}\` is inside a public/build output directory`,
          file: relPath,
          line: 1,
          impact: 'Files inside `public/`, `dist/`, `build/`, or `out/` are served directly over HTTP, exposing all secrets in `.env` to anyone.',
          recommendation: `Delete \`${relPath}\` from the build/public folder immediately, rotate all credentials inside it, and configure your build script not to copy \`.env*\` files.`,
          cwe: 'CWE-538',
        });
        continue;
      }

      if (ctx.gitTrackedFiles.has(relPath)) {
        findings.push({
          ruleId: RULE_ID,
          ruleName: RULE_NAME,
          severity: 'critical',
          message: `Environment file \`${relPath}\` is tracked in Git`,
          file: relPath,
          line: 1,
          impact: 'Tracked `.env` files are committed to repository history and accessible to anyone with repo read access.',
          recommendation: `Run \`git rm --cached ${relPath}\`, add \`${base}\` (or \`.env*\`) to \`.gitignore\`, and rotate all secrets stored in it.`,
          cwe: 'CWE-312',
        });
        continue;
      }

      if (ctx.isGitRepo && !isEnvCoveredByGitignore(gitignoreContent, relPath)) {
        findings.push({
          ruleId: RULE_ID,
          ruleName: RULE_NAME,
          severity: 'high',
          message: `Environment file \`${relPath}\` is not ignored in \`.gitignore\``,
          file: relPath,
          line: 1,
          impact: 'Without an explicit `.gitignore` entry, running `git add .` can accidentally commit secrets to version control.',
          recommendation: `Add \`.env*\` (and \`!.env.example\`) to \`.gitignore\`.`,
          cwe: 'CWE-538',
        });
      }
    }

    // 2. Check shipped/public source map files (.js.map / .css.map)
    const exposedMapFiles = ctx.files.filter(
      (relPath) => PUBLIC_OR_BUILD_DIR_RE.test(relPath) && SOURCE_MAP_EXT_RE.test(relPath)
    );

    if (exposedMapFiles.length > 0) {
      const sample = exposedMapFiles.slice(0, 3).join(', ');
      const extra = exposedMapFiles.length > 3 ? ` (+${exposedMapFiles.length - 3} more)` : '';
      findings.push({
        ruleId: RULE_ID,
        ruleName: RULE_NAME,
        severity: 'high',
        message: `${exposedMapFiles.length} source map file(s) found in public/build directory: ${sample}${extra}`,
        file: exposedMapFiles[0],
        line: 1,
        impact: 'Public `.map` files allow attackers to reconstruct your full unminified TypeScript/React source code, comments, and internal API logic from production.',
        recommendation: 'Disable public source map emission for production builds (or use `hidden` source maps uploaded privately to your error tracker, then delete `.map` files from `dist/`/`public/`).',
        cwe: 'CWE-540',
      });
    }

    // 3. Check Next.js productionBrowserSourceMaps: true
    for (const nextCfg of NEXT_CONFIG_FILES) {
      const content = ctx.readText(nextCfg);
      if (!content) continue;
      const re = /productionBrowserSourceMaps\s*:\s*true\b/;
      if (re.test(content)) {
        findings.push({
          ruleId: RULE_ID,
          ruleName: RULE_NAME,
          severity: 'high',
          message: `\`productionBrowserSourceMaps: true\` enabled in \`${nextCfg}\``,
          file: nextCfg,
          line: findLine(content, re),
          impact: 'Next.js will serve full client-side source maps in production, exposing original source files to every visitor.',
          recommendation: `Remove \`productionBrowserSourceMaps: true\` or set it to \`false\` in \`${nextCfg}\`.`,
          cwe: 'CWE-540',
        });
      }
    }

    // 4. Check Vite / tsup / Rollup / esbuild bundler configs for exposed sourcemaps
    for (const relPath of ctx.files) {
      if (!BUNDLER_CONFIG_RE.test(relPath)) continue;
      const content = ctx.readText(relPath);
      if (!content) continue;

      const re = /\bsourcemap\s*:\s*(true|['"`]inline['"`])/i;
      const m = content.match(re);
      if (m) {
        findings.push({
          ruleId: RULE_ID,
          ruleName: RULE_NAME,
          severity: 'medium',
          message: `Bundler config \`${relPath}\` enables public/inline source maps (\`sourcemap: ${m[1]}\`)`,
          file: relPath,
          line: findLine(content, re),
          impact: 'Emitting public or inline source maps in production bundles leaks original source code to end users.',
          recommendation: `Use \`sourcemap: 'hidden'\` (if uploading to Sentry/Datadog) or \`sourcemap: false\` for production builds in \`${relPath}\`.`,
          cwe: 'CWE-540',
        });
      }
    }

    // 5. Check tsconfig.json for inlineSourceMap: true
    const tsconfig = ctx.readText('tsconfig.json');
    if (tsconfig) {
      const inlineMapRe = /"inlineSourceMap"\s*:\s*true/;
      if (inlineMapRe.test(tsconfig)) {
        findings.push({
          ruleId: RULE_ID,
          ruleName: RULE_NAME,
          severity: 'medium',
          message: '`inlineSourceMap: true` enabled in `tsconfig.json`',
          file: 'tsconfig.json',
          line: findLine(tsconfig, inlineMapRe),
          impact: 'Inline source maps embed full original TypeScript sources as base64 inside compiled JS output.',
          recommendation: 'Disable `inlineSourceMap` in `tsconfig.json` for production builds.',
          cwe: 'CWE-540',
        });
      }
    }

    return findings;
  },
};
