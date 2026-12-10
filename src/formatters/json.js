/**
 * Machine-readable JSON formatter for vibe-audit.
 * @param {Awaited<ReturnType<import('../core/scanner.js').scanProject>>} result
 * @param {string} [version]
 * @returns {string}
 */
export function formatJson(result, version = '0.1.0') {
  return JSON.stringify(
    {
      schemaVersion: '1.0.0',
      tool: {
        name: 'vibe-audit',
        version,
      },
      summary: {
        rootDir: result.rootDir,
        filesScanned: result.filesScanned,
        rulesRun: result.rulesRun,
        ai: result.ai,
        durationMs: result.durationMs,
        score: result.score,
        grade: result.grade,
        shouldFail: result.shouldFail,
        failOn: result.failOn,
        counts: result.counts,
      },
      findings: result.findings,
    },
    null,
    2
  );
}
