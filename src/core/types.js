/**
 * @typedef {'critical' | 'high' | 'medium' | 'low' | 'info'} Severity
 */

/**
 * @typedef {Object} Finding
 * @property {string} ruleId
 * @property {string} ruleName
 * @property {Severity} severity
 * @property {string} message
 * @property {string} file - Relative path from scan root (POSIX forward slashes)
 * @property {number} [line] - 1-based line number
 * @property {number} [column] - 1-based column number
 * @property {string} [snippet] - Redacted offending snippet
 * @property {string} impact - Why this matters
 * @property {string} recommendation - How to fix it
 * @property {string} [cwe] - Optional CWE identifier
 */

/**
 * @typedef {Object} ScanContext
 * @property {string} rootDir - Absolute path to target directory
 * @property {string[]} files - Relative POSIX paths of discovered files (filtered by default/ignore)
 * @property {string[]} allFiles - All discovered relative POSIX paths (including dist/build/.env before ignore)
 * @property {Set<string>} gitTrackedFiles - Tracked files from `git ls-files` (empty if not a git repo)
 * @property {boolean} isGitRepo
 * @property {Record<string, any> | null} packageJson
 * @property {(relPath: string) => string | null} readText - Cached UTF-8 file reader
 * @property {(relPath: string) => boolean} exists - Check if relative file exists
 */

/**
 * @typedef {Object} Rule
 * @property {string} id
 * @property {string} name
 * @property {string} description
 * @property {Severity} defaultSeverity
 * @property {string[]} [tags]
 * @property {(ctx: ScanContext) => Promise<Finding[]> | Finding[]} run
 */

export const SEVERITY_ORDER = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
});

export const SEVERITY_WEIGHT = Object.freeze({
  critical: 25,
  high: 15,
  medium: 7,
  low: 3,
  info: 0,
});

/**
 * Normalize a severity string or return null if invalid.
 * @param {string} value
 * @returns {Severity | null}
 */
export function parseSeverity(value) {
  if (!value) return null;
  const normalized = String(value).trim().toLowerCase();
  if (normalized in SEVERITY_ORDER) {
    return /** @type {Severity} */ (normalized);
  }
  return null;
}
