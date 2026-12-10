/**
 * Markdown PR comment / summary formatter for vibe-audit.
 * @param {Awaited<ReturnType<import('../core/scanner.js').scanProject>>} result
 * @param {string} [version]
 * @returns {string}
 */
export function formatMarkdown(result, version = '0.2.0') {
  const c = result.counts;
  const status = result.shouldFail ? `❌ FAIL (severity >= ${result.failOn})` : '✅ PASS';
  const lines = [
    `## 🛡️ vibe-audit Security Report (v${version})`,
    '',
    `**Status:** ${status} | **Grade:** \`${result.grade || 'A'}\` (\`${result.score}/100\`) | **Files:** ${result.filesScanned} | **Duration:** ${result.durationMs}ms`,
    '',
    '| Critical | High | Medium | Low | Info | Total |',
    '| :---: | :---: | :---: | :---: | :---: | :---: |',
    `| ${c.critical} | ${c.high} | ${c.medium} | ${c.low} | ${c.info} | **${c.total}** |`,
    '',
  ];

  if (result.findings.length === 0) {
    lines.push('No security issues found.');
    return lines.join('\n');
  }

  lines.push(
    '### Findings',
    '',
    '| Severity | Rule | Location | Issue | Fix |',
    '| :--- | :--- | :--- | :--- | :--- |'
  );

  for (const f of result.findings) {
    const loc = f.line ? `${f.file}:${f.line}` : f.file;
    const msg = f.message.replace(/\|/g, '\\|');
    const fix = f.recommendation.replace(/\|/g, '\\|');
    lines.push(`| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${loc}\` | ${msg} | ${fix} |`);
  }

  return lines.join('\n');
}
