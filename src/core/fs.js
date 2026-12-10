import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const DEFAULT_SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  '.turbo',
  '.vercel',
  '.netlify',
  '.pnpm-store',
  'coverage',
  '__pycache__',
  '.pytest_cache',
  '.venv',
  'venv',
]);

const SKIP_SUBPATHS = new Set([
  '.next/cache',
  '.next/types',
  '.nuxt/cache',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.avif', '.bmp', '.tiff',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.mp3', '.mp4', '.wav', '.ogg', '.webm', '.mov', '.avi',
  '.pdf', '.zip', '.tar', '.gz', '.7z', '.rar', '.br',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm', '.node',
  '.sqlite', '.db',
]);

const MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024; // 2 MB

/**
 * Convert OS path to POSIX forward-slash relative path.
 * @param {string} p
 * @returns {string}
 */
export function toPosix(p) {
  return p.split(path.sep).join('/');
}

/**
 * Compile a simple gitignore/glob pattern into a RegExp.
 * @param {string} pattern
 * @returns {RegExp | null}
 */
function compileGlob(pattern) {
  const cleaned = pattern.trim().replace(/^\/+/, '').replace(/\/+$/, '');
  if (!cleaned || cleaned.startsWith('#')) return null;

  let regexStr = '';
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (ch === '*') {
      if (cleaned[i + 1] === '*') {
        if (cleaned[i + 2] === '/') {
          regexStr += '(?:.*/)?';
          i += 2;
        } else {
          regexStr += '.*';
          i += 1;
        }
      } else {
        regexStr += '[^/]*';
      }
    } else if (ch === '?') {
      regexStr += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      regexStr += `\\${ch}`;
    } else {
      regexStr += ch;
    }
  }

  if (cleaned.includes('/')) {
    return new RegExp(`^${regexStr}(?:/.*)?$`);
  }
  return new RegExp(`(?:^|/)${regexStr}(?:/.*)?$`);
}

/**
 * Parse .vibeauditignore and CLI ignore patterns.
 * @param {string} rootDir
 * @param {string[]} extraIgnores
 * @returns {RegExp[]}
 */
export function loadIgnoreMatchers(rootDir, extraIgnores = []) {
  const patterns = [...extraIgnores];
  const ignoreFile = path.join(rootDir, '.vibeauditignore');
  if (fs.existsSync(ignoreFile)) {
    try {
      const content = fs.readFileSync(ignoreFile, 'utf8');
      for (const line of content.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (trimmed && !trimmed.startsWith('#')) {
          patterns.push(trimmed);
        }
      }
    } catch {
      // Ignore unreadable .vibeauditignore
    }
  }
  return patterns.map(compileGlob).filter(Boolean);
}

/**
 * Check if a relative POSIX path matches any ignore matcher.
 * @param {string} relPath
 * @param {RegExp[]} matchers
 * @returns {boolean}
 */
export function isIgnoredPath(relPath, matchers) {
  for (const re of matchers) {
    if (re.test(relPath)) return true;
  }
  return false;
}

/**
 * Walk rootDir recursively and collect relative POSIX file paths.
 * Intentionally includes dist/, build/, public/, .env*, and config files.
 * @param {string} rootDir
 * @returns {string[]}
 */
export function walkFiles(rootDir) {
  /** @type {string[]} */
  const results = [];

  /**
   * @param {string} currentAbs
   * @param {string} currentRel
   */
  function visit(currentAbs, currentRel) {
    let entries;
    try {
      entries = fs.readdirSync(currentAbs, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const name = entry.name;
      const rel = currentRel ? `${currentRel}/${name}` : name;
      const abs = path.join(currentAbs, name);

      if (entry.isSymbolicLink()) {
        continue;
      }

      if (entry.isDirectory()) {
        if (DEFAULT_SKIP_DIRS.has(name) || SKIP_SUBPATHS.has(rel)) {
          continue;
        }
        visit(abs, rel);
      } else if (entry.isFile()) {
        results.push(rel);
      }
    }
  }

  visit(rootDir, '');
  results.sort();
  return results;
}

/**
 * Query `git ls-files` safely if inside a git repository.
 * @param {string} rootDir
 * @returns {{ isGitRepo: boolean, tracked: Set<string> }}
 */
export function getGitInfo(rootDir) {
  const gitDir = path.join(rootDir, '.git');
  if (!fs.existsSync(gitDir)) {
    return { isGitRepo: false, tracked: new Set() };
  }
  try {
    const stdout = execFileSync('git', ['ls-files', '-z'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 3000,
    });
    const tracked = new Set(
      stdout
        .split('\0')
        .map((s) => s.trim())
        .filter(Boolean)
    );
    return { isGitRepo: true, tracked };
  } catch {
    return { isGitRepo: true, tracked: new Set() };
  }
}

/**
 * Get git-staged or git-changed relative POSIX paths.
 * @param {string} rootDir
 * @param {'staged' | 'changed'} mode
 * @returns {Set<string>}
 */
export function getGitFilteredFiles(rootDir, mode) {
  try {
    if (mode === 'staged') {
      const stdout = execFileSync('git', ['diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z'], {
        cwd: rootDir,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: 3000,
      });
      return new Set(stdout.split('\0').map((s) => s.trim()).filter(Boolean));
    }

    const stdout = execFileSync('git', ['status', '--porcelain', '-z'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 3000,
    });
    const files = new Set();
    for (const entry of stdout.split('\0')) {
      if (!entry || entry.length < 4) continue;
      const status = entry.slice(0, 2);
      if (status.includes('D')) continue;
      const rel = entry.slice(3).trim();
      if (rel) files.add(rel);
    }
    return files;
  } catch {
    return new Set();
  }
}

/**
 * Check if a file extension looks binary or oversized for text scanning.
 * @param {string} absPath
 * @returns {boolean}
 */
export function isScannableTextFile(absPath) {
  const ext = path.extname(absPath).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) return false;
  try {
    const stat = fs.statSync(absPath);
    if (!stat.isFile() || stat.size > MAX_FILE_SIZE_BYTES) return false;
    return true;
  } catch {
    return false;
  }
}

/**
 * Check whether a finding is suppressed via inline `vibe-audit-ignore` comment.
 * @param {string | null} fileContent
 * @param {number | undefined} lineNumber - 1-based line number
 * @param {string} ruleId
 * @returns {boolean}
 */
export function isInlineSuppressed(fileContent, lineNumber, ruleId) {
  if (!fileContent || !lineNumber || lineNumber < 1) return false;
  const lines = fileContent.split(/\r?\n/);
  const checkLines = [lines[lineNumber - 1], lines[lineNumber - 2]].filter(Boolean);

  for (const text of checkLines) {
    const match = text.match(/vibe-audit-ignore(?::?\s+([a-z0-9,-]+))?/i);
    if (!match) continue;
    if (!match[1]) return true;
    const ids = match[1].split(',').map((s) => s.trim().toLowerCase());
    if (ids.includes(ruleId.toLowerCase()) || ids.includes('all')) {
      return true;
    }
  }
  return false;
}
