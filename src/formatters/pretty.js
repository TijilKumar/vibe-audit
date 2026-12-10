/**
 * ANSI colorized terminal formatter for vibe-audit.
 */

function createStyler(useColor) {
  const wrap = (code) => (text) => (useColor ? `\x1b[${code}m${text}\x1b[0m` : String(text));
  return {
    bold: wrap('1'),
    dim: wrap('2'),
    red: wrap('31'),
    green: wrap('32'),
    yellow: wrap('33'),
    blue: wrap('34'),
    magenta: wrap('35'),
    cyan: wrap('36'),
    gray: wrap('90'),
    bgRed: wrap('41;97;1'),
    bgYellow: wrap('43;30;1'),
    bgCyan: wrap('46;30;1'),
    bgGreen: wrap('42;30;1'),
  };
}

function severityBadge(severity, s) {
  switch (severity) {
    case 'critical':
      return s.bgRed(' CRIT ');
    case 'high':
      return s.red(s.bold('[HIGH]'));
    case 'medium':
      return s.yellow(s.bold('[MED ]'));
    case 'low':
      return s.cyan('[LOW ]');
    default:
      return s.gray('[INFO]');
  }
}

function scoreColor(score, s) {
  if (score >= 90) return s.green(s.bold(`${score}/100`));
  if (score >= 70) return s.yellow(s.bold(`${score}/100`));
  return s.red(s.bold(`${score}/100`));
}

/**
 * Format a scan result into human-readable terminal output.
 * @param {Awaited<ReturnType<import('../core/scanner.js').scanProject>>} result
 * @param {Object} [options]
 * @param {boolean} [options.color]
 * @param {boolean} [options.quiet]
 * @param {string} [options.version]
 * @returns {string}
 */
export function formatPretty(result, options = {}) {
  const useColor = options.color ?? (process.stdout.isTTY && !process.env.NO_COLOR);
  const s = createStyler(useColor);
  const lines = [];

  if (!options.quiet) {
    lines.push('');
    lines.push(
      `${s.bold(s.cyan('vibe-audit'))} ${s.dim(`v${options.version || '0.1.0'}`)} ${s.dim('—')} Instant Security Audit`
    );
    lines.push(
      s.dim(
        `Target: ${result.rootDir} | Files: ${result.filesScanned} | Rules: ${result.rulesRun.length} | Time: ${result.durationMs}ms`
      )
    );
    if (result.ai?.enabled) {
      const total = result.ai.totalEligible ?? result.ai.filesAnalyzed;
      const batchInfo = result.ai.batches > 1 ? ` across ${result.ai.batches} batches` : '';
      lines.push(
        s.magenta(`AI Mode: Gemini (${result.ai.model}) analyzed ${result.ai.filesAnalyzed}/${total} source file(s)${batchInfo}`)
      );
    }
    lines.push(s.dim('─'.repeat(72)));
  }

  if (result.findings.length === 0) {
    lines.push('');
    lines.push(`  ${s.bgGreen(' PASS ')} ${s.bold('No security issues found!')}`);
    lines.push(`  Grade: ${s.green(s.bold(result.grade || 'A+'))}  |  Security Score: ${scoreColor(result.score, s)}`);
    lines.push('');
    return lines.join('\n');
  }

  lines.push('');
  for (const f of result.findings) {
    const loc = f.line ? `${f.file}:${f.line}${f.column ? `:${f.column}` : ''}` : f.file;
    lines.push(`${severityBadge(f.severity, s)} ${s.bold(f.message)}`);
    lines.push(`       ${s.cyan(loc)} ${s.dim(`(${f.ruleId}${f.cwe ? ` · ${f.cwe}` : ''})`)}`);
    if (f.snippet) {
      lines.push(`       ${s.gray('Code:')} ${s.dim(f.snippet)}`);
    }
    if (!options.quiet) {
      lines.push(`       ${s.yellow('Why:')}  ${f.impact}`);
      lines.push(`       ${s.green('Fix:')}  ${f.recommendation}`);
    }
    lines.push('');
  }

  lines.push(s.dim('─'.repeat(72)));
  const c = result.counts;
  const breakdown = [
    c.critical ? s.red(`${c.critical} critical`) : '0 critical',
    c.high ? s.red(`${c.high} high`) : '0 high',
    c.medium ? s.yellow(`${c.medium} medium`) : '0 medium',
    c.low ? s.cyan(`${c.low} low`) : '0 low',
    c.info ? s.gray(`${c.info} info`) : '0 info',
  ].join(' · ');

  const status = result.shouldFail
    ? s.bgRed(` FAIL (severity >= ${result.failOn}) `)
    : s.bgGreen(' PASS ');

  lines.push(`${status}  Grade: ${s.bold(result.grade || 'A')}  |  Score: ${scoreColor(result.score, s)}  |  Findings: ${s.bold(String(c.total))} (${breakdown})`);
  lines.push('');

  return lines.join('\n');
}
