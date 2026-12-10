import fs from 'node:fs';
import path from 'node:path';
import {
  getGitFilteredFiles,
  getGitInfo,
  isIgnoredPath,
  isInlineSuppressed,
  isScannableTextFile,
  loadIgnoreMatchers,
  walkFiles,
} from './fs.js';
import { computeGrade, loadProjectConfig } from './config.js';
import { SEVERITY_ORDER, SEVERITY_WEIGHT } from './types.js';
import { ALL_RULES } from '../rules/index.js';
import { runGeminiReview } from '../ai/gemini.js';

/**
 * Calculate a 0-100 security score from findings.
 * @param {import('./types.js').Finding[]} findings
 * @returns {number}
 */
export function computeSecurityScore(findings) {
  let penalty = 0;
  for (const f of findings) {
    penalty += SEVERITY_WEIGHT[f.severity] ?? 0;
  }
  return Math.max(0, 100 - penalty);
}

/**
 * Build a ScanContext for a directory.
 * @param {string} targetDir
 * @param {Object} [options]
 * @param {string[]} [options.ignore]
 * @param {'staged' | 'changed'} [options.gitScope]
 * @returns {import('./types.js').ScanContext}
 */
export function createScanContext(targetDir, options = {}) {
  const rootDir = path.resolve(targetDir);
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new Error(`Target directory does not exist: ${rootDir}`);
  }

  const allFiles = walkFiles(rootDir);
  const ignoreMatchers = loadIgnoreMatchers(rootDir, options.ignore || []);
  let files = allFiles.filter((rel) => !isIgnoredPath(rel, ignoreMatchers));

  if (options.gitScope === 'staged' || options.gitScope === 'changed') {
    const scoped = getGitFilteredFiles(rootDir, options.gitScope);
    files = files.filter((rel) => scoped.has(rel));
  }

  const fileSet = new Set(allFiles);

  /** @type {Map<string, string | null>} */
  const textCache = new Map();

  /**
   * @param {string} relPath
   * @returns {string | null}
   */
  function readText(relPath) {
    if (textCache.has(relPath)) {
      return textCache.get(relPath) ?? null;
    }
    const absPath = path.join(rootDir, relPath);
    if (!isScannableTextFile(absPath)) {
      textCache.set(relPath, null);
      return null;
    }
    try {
      const content = fs.readFileSync(absPath, 'utf8');
      if (content.includes('\0')) {
        textCache.set(relPath, null);
        return null;
      }
      textCache.set(relPath, content);
      return content;
    } catch {
      textCache.set(relPath, null);
      return null;
    }
  }

  /**
   * @param {string} relPath
   * @returns {boolean}
   */
  function exists(relPath) {
    return fileSet.has(relPath);
  }

  let packageJson = null;
  const pkgText = readText('package.json');
  if (pkgText) {
    try {
      packageJson = JSON.parse(pkgText);
    } catch {
      packageJson = null;
    }
  }

  const gitInfo = getGitInfo(rootDir);

  return {
    rootDir,
    files,
    allFiles,
    gitTrackedFiles: gitInfo.tracked,
    isGitRepo: gitInfo.isGitRepo,
    packageJson,
    readText,
    exists,
  };
}

/**
 * Execute vibe-audit rules against a target directory.
 * @param {string} targetDir
 * @param {Object} [options]
 * @param {import('./types.js').Rule[]} [options.rules]
 * @param {string[]} [options.includeRules]
 * @param {string[]} [options.excludeRules]
 * @param {import('./types.js').Severity} [options.minSeverity]
 * @param {import('./types.js').Severity | 'none'} [options.failOn]
 * @param {string[]} [options.ignore]
 * @param {'staged' | 'changed'} [options.gitScope]
 * @param {boolean} [options.ai]
 * @param {string} [options.aiKey]
 * @param {string} [options.aiProxy]
 * @param {string} [options.aiModel]
 * @param {number} [options.aiMaxFiles]
 * @param {typeof globalThis.fetch} [options.fetchImpl]
 */
export async function scanProject(targetDir, options = {}) {
  const startTime = Date.now();
  const rootResolved = path.resolve(targetDir);
  const projectConfig = loadProjectConfig(rootResolved);
  const merged = {
    ...projectConfig,
    ...Object.fromEntries(Object.entries(options).filter(([, v]) => v !== undefined)),
    ignore: [...(projectConfig.ignore || []), ...(options.ignore || [])],
  };

  const ctx = createScanContext(targetDir, {
    ignore: merged.ignore,
    gitScope: merged.gitScope,
  });

  const availableRules = merged.rules || ALL_RULES;
  const includeSet = merged.includeRules?.length
    ? new Set(merged.includeRules.map((r) => r.trim()))
    : null;
  const excludeSet = new Set((merged.excludeRules || []).map((r) => r.trim()));

  const activeRules = availableRules.filter((rule) => {
    if (includeSet && !includeSet.has(rule.id)) return false;
    if (excludeSet.has(rule.id)) return false;
    return true;
  });

  /** @type {import('./types.js').Finding[]} */
  const rawFindings = [];
  for (const rule of activeRules) {
    const ruleFindings = await rule.run(ctx);
    for (const finding of ruleFindings) {
      const content = finding.file ? ctx.readText(finding.file) : null;
      if (isInlineSuppressed(content, finding.line, finding.ruleId)) {
        continue;
      }
      rawFindings.push(finding);
    }
  }

  const rulesRun = activeRules.map((r) => r.id);
  let aiMeta = { enabled: false };

  if (merged.ai && !excludeSet.has('gemini-ai-review')) {
    const aiRes = await runGeminiReview(ctx, {
      apiKey: merged.aiKey,
      proxyUrl: merged.aiProxy,
      model: merged.aiModel,
      maxFiles: merged.aiMaxFiles,
      existingFindings: rawFindings,
      fetchImpl: merged.fetchImpl,
    });
    rulesRun.push('gemini-ai-review');
    aiMeta = {
      enabled: true,
      model: aiRes.model,
      filesAnalyzed: aiRes.filesAnalyzed,
      totalEligible: aiRes.totalEligible,
      batches: aiRes.batches,
    };
    for (const finding of aiRes.findings) {
      const content = finding.file ? ctx.readText(finding.file) : null;
      if (isInlineSuppressed(content, finding.line, finding.ruleId)) {
        continue;
      }
      rawFindings.push(finding);
    }
  }

  const minSeverity = merged.minSeverity || 'info';
  const minRank = SEVERITY_ORDER[minSeverity] ?? 0;

  const findings = rawFindings
    .filter((f) => (SEVERITY_ORDER[f.severity] ?? 0) >= minRank)
    .sort((a, b) => {
      const sevDiff = (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0);
      if (sevDiff !== 0) return sevDiff;
      const fileDiff = a.file.localeCompare(b.file);
      if (fileDiff !== 0) return fileDiff;
      return (a.line ?? 0) - (b.line ?? 0);
    });

  const counts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: findings.length,
  };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  }

  const failOn = merged.failOn ?? 'high';
  let shouldFail = false;
  if (failOn !== 'none') {
    const failRank = SEVERITY_ORDER[failOn] ?? SEVERITY_ORDER.high;
    shouldFail = findings.some((f) => (SEVERITY_ORDER[f.severity] ?? 0) >= failRank);
  }

  const durationMs = Date.now() - startTime;
  const score = computeSecurityScore(findings);
  const grade = computeGrade(score);

  return {
    rootDir: ctx.rootDir,
    filesScanned: ctx.files.length,
    gitScope: merged.gitScope || 'all',
    rulesRun,
    ai: aiMeta,
    durationMs,
    score,
    grade,
    counts,
    shouldFail,
    failOn,
    findings,
  };
}
