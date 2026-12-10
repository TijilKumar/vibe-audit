import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import { scanProject } from './core/scanner.js';
import { applyAutoFixes } from './core/fixer.js';
import { initProjectConfig } from './core/init.js';
import { parseSeverity } from './core/types.js';
import { ALL_RULES } from './rules/index.js';
import { formatPretty } from './formatters/pretty.js';
import { formatJson } from './formatters/json.js';
import { formatSarif } from './formatters/sarif.js';
import { formatHtml } from './formatters/html.js';
import { formatMarkdown } from './formatters/markdown.js';
import { DEFAULT_GEMINI_MODEL } from './ai/gemini.js';

function getPackageVersion() {
  try {
    const dir = path.dirname(fileURLToPath(import.meta.url));
    const pkgPath = path.resolve(dir, '../package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    return pkg.version || '0.2.0';
  } catch {
    return '0.2.0';
  }
}

function printHelp(version) {
  console.log(`
vibe-audit v${version} — Instant security audit CLI, auto-fixer & GitHub Action

Usage:
  vibe-audit [path] [options]

Options:
  -f, --format <type>       Output format: pretty | json | sarif | html | markdown (default: pretty)
  -s, --severity <level>    Minimum severity to report: critical | high | medium | low | info
      --fail-on <level>     Exit 1 if findings >= level: critical | high | medium | low | none
  -r, --rule <id>           Only run specified rule ID(s) (repeatable or comma-separated)
  -x, --exclude-rule <id>   Skip specified rule ID(s) (repeatable or comma-separated)
  -i, --ignore <glob>       Additional ignore glob pattern (repeatable)
  -o, --output <file>       Write formatted output to a file in addition to stdout
      --fix                 Auto-fix safe issues (.gitignore, vercel.json headers, next.config sourcemaps)
      --dry-run             Preview --fix changes without modifying files
      --init                Create starter .vibeauditrc.json and .vibeauditignore
      --staged              Only scan git-staged files (ideal for pre-commit hooks)
      --changed             Only scan git-modified/untracked files
      --watch               Watch for file changes and re-scan live
      --ai                  Enable Gemini AI deep source analysis (GEMINI_API_KEY or AI proxy)
      --ai-all              Analyze ALL eligible source files with Gemini AI (batched)
      --ai-model <model>    Gemini model to use (default: ${DEFAULT_GEMINI_MODEL})
      --ai-max-files <n>    Max prioritized source files sent to Gemini AI (default: 100, 0 = all)
      --ai-proxy <url>      Hosted AI proxy URL (keeps GEMINI_API_KEY server-side)
      --ai-key <key>        Explicit Gemini API key (prefer GEMINI_API_KEY env var)
  -q, --quiet               Compact terminal output
      --no-color            Disable ANSI colors
      --list-rules          List all built-in security rules
  -v, --version             Print version
  -h, --help                Show help

Examples:
  npx vibe-audit
  npx vibe-audit --fix
  npx vibe-audit --staged --fail-on high
  npx vibe-audit --ai
  npx vibe-audit --format html --output audit-report.html
  npx vibe-audit --format sarif --output vibe-audit.sarif
`);
}

function splitList(values) {
  if (!values) return undefined;
  const list = values
    .flatMap((v) => String(v).split(','))
    .map((s) => s.trim())
    .filter(Boolean);
  return list.length ? list : undefined;
}

function formatResult(result, format, version, opts) {
  switch (format) {
    case 'json':
      return formatJson(result, version);
    case 'sarif':
      return formatSarif(result, version);
    case 'html':
      return formatHtml(result, version);
    case 'markdown':
      return formatMarkdown(result, version);
    default:
      return formatPretty(result, {
        color: opts['no-color'] ? false : undefined,
        quiet: opts.quiet,
        version,
      });
  }
}

/**
 * Run the CLI with given argv.
 * @param {string[]} argv
 * @returns {Promise<number>} Exit code
 */
export async function runCli(argv = process.argv.slice(2)) {
  const version = getPackageVersion();

  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        format: { type: 'string', short: 'f', default: 'pretty' },
        severity: { type: 'string', short: 's' },
        'fail-on': { type: 'string' },
        rule: { type: 'string', short: 'r', multiple: true },
        'exclude-rule': { type: 'string', short: 'x', multiple: true },
        ignore: { type: 'string', short: 'i', multiple: true },
        output: { type: 'string', short: 'o' },
        fix: { type: 'boolean', default: false },
        'dry-run': { type: 'boolean', default: false },
        init: { type: 'boolean', default: false },
        staged: { type: 'boolean', default: false },
        changed: { type: 'boolean', default: false },
        watch: { type: 'boolean', default: false },
        ai: { type: 'boolean', default: false },
        'ai-all': { type: 'boolean', default: false },
        'ai-model': { type: 'string' },
        'ai-max-files': { type: 'string' },
        'ai-proxy': { type: 'string' },
        'ai-key': { type: 'string' },
        quiet: { type: 'boolean', short: 'q', default: false },
        'no-color': { type: 'boolean', default: false },
        'list-rules': { type: 'boolean', default: false },
        version: { type: 'boolean', short: 'v', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    });
  } catch (err) {
    console.error(`Error: ${err.message}`);
    console.error('Run `vibe-audit --help` for usage.');
    return 2;
  }

  const opts = parsed.values;

  if (opts.help) {
    printHelp(version);
    return 0;
  }

  if (opts.version) {
    console.log(version);
    return 0;
  }

  if (opts['list-rules']) {
    console.log('\nBuilt-in vibe-audit rules:\n');
    for (const rule of ALL_RULES) {
      console.log(`  ${rule.id.padEnd(30)} [${rule.defaultSeverity.toUpperCase().padEnd(8)}]  ${rule.description}`);
    }
    console.log(`  ${'gemini-ai-review'.padEnd(30)} [${'OPT-IN'.padEnd(8)}]  Deep semantic review via Google Gemini AI (--ai)\n`);
    return 0;
  }

  const targetDir = parsed.positionals[0] || '.';

  if (opts.init) {
    try {
      const res = initProjectConfig(targetDir);
      if (res.created.length) console.log(`Created: ${res.created.join(', ')}`);
      if (res.skipped.length) console.log(`Already exists (skipped): ${res.skipped.join(', ')}`);
      return 0;
    } catch (err) {
      console.error(`vibe-audit init error: ${err.message}`);
      return 2;
    }
  }

  const format = String(opts.format || 'pretty').toLowerCase();
  if (!['pretty', 'json', 'sarif', 'html', 'markdown'].includes(format)) {
    console.error(`Invalid --format "${opts.format}". Expected pretty, json, sarif, html, or markdown.`);
    return 2;
  }

  let minSeverity;
  if (opts.severity !== undefined) {
    minSeverity = parseSeverity(opts.severity);
    if (!minSeverity) {
      console.error(`Invalid --severity "${opts.severity}".`);
      return 2;
    }
  }

  let failOn;
  if (opts['fail-on'] !== undefined) {
    const failOnRaw = String(opts['fail-on']).toLowerCase();
    failOn = failOnRaw === 'none' ? 'none' : parseSeverity(failOnRaw);
    if (!failOn) {
      console.error(`Invalid --fail-on "${opts['fail-on']}".`);
      return 2;
    }
  }

  let aiMaxFiles;
  if (opts['ai-all']) {
    aiMaxFiles = 0;
  } else if (opts['ai-max-files'] !== undefined) {
    const n = Number.parseInt(opts['ai-max-files'], 10);
    if (!Number.isFinite(n) || n < 0 || n > 500) {
      console.error('Invalid --ai-max-files value. Expected an integer between 0 (all) and 500.');
      return 2;
    }
    aiMaxFiles = n;
  }

  const gitScope = opts.staged ? 'staged' : opts.changed ? 'changed' : undefined;

  const scanOptions = {
    includeRules: splitList(opts.rule),
    excludeRules: splitList(opts['exclude-rule']),
    ignore: opts.ignore || [],
    gitScope,
    minSeverity,
    failOn,
    ai: opts.ai ? true : undefined,
    aiKey: opts['ai-key'],
    aiProxy: opts['ai-proxy'],
    aiModel: opts['ai-model'],
    aiMaxFiles,
  };

  const runOnce = async () => {
    let result = await scanProject(targetDir, scanOptions);

    if (opts.fix || opts['dry-run']) {
      const fixRes = applyAutoFixes(result.rootDir, result.findings, { dryRun: opts['dry-run'] });
      if (fixRes.applied.length > 0 && format === 'pretty') {
        console.log(fixRes.dryRun ? '\n[dry-run] Would apply fixes:' : '\nApplied auto-fixes:');
        for (const item of fixRes.applied) {
          console.log(`  ✔ ${item.file}: ${item.action}`);
        }
      }
      if (!fixRes.dryRun && fixRes.applied.length > 0) {
        result = await scanProject(targetDir, scanOptions);
      }
    }

    const outputText = formatResult(result, format, version, opts);

    if (opts.output) {
      const outPath = path.resolve(opts.output);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, outputText, 'utf8');
    }

    if (format === 'html' && opts.output) {
      console.log(`HTML security report written to ${path.resolve(opts.output)} (Grade: ${result.grade}, Score: ${result.score}/100)`);
    } else {
      process.stdout.write(outputText.endsWith('\n') ? outputText : `${outputText}\n`);
    }

    return result;
  };

  let result;
  try {
    result = await runOnce();
  } catch (err) {
    console.error(`vibe-audit error: ${err.message}`);
    return 2;
  }

  if (opts.watch) {
    console.log(`\nWatching ${result.rootDir} for changes... (Ctrl+C to stop)`);
    let timer = null;
    fs.watch(result.rootDir, { recursive: true }, (_event, filename) => {
      if (!filename || /(?:node_modules|\.git|\.next)[/\\]/.test(filename)) return;
      clearTimeout(timer);
      timer = setTimeout(async () => {
        try {
          console.clear();
          await runOnce();
        } catch (err) {
          console.error(`vibe-audit watch error: ${err.message}`);
        }
      }, 250);
    });
    await new Promise(() => {});
  }

  return result.shouldFail ? 1 : 0;
}
