import fs from 'node:fs';
import path from 'node:path';
import { parseSeverity } from './types.js';

const CONFIG_FILENAMES = ['.vibeauditrc.json', 'vibe-audit.config.json'];

/**
 * Compute letter grade from 0-100 security score.
 * @param {number} score
 * @returns {'A+' | 'A' | 'B' | 'C' | 'D' | 'F'}
 */
export function computeGrade(score) {
  if (score === 100) return 'A+';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 65) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

/**
 * Load optional .vibeauditrc.json or vibe-audit.config.json from rootDir.
 * @param {string} rootDir
 * @returns {Record<string, any>}
 */
export function loadProjectConfig(rootDir) {
  for (const name of CONFIG_FILENAMES) {
    const abs = path.join(rootDir, name);
    if (!fs.existsSync(abs)) continue;
    try {
      const raw = JSON.parse(fs.readFileSync(abs, 'utf8'));
      if (!raw || typeof raw !== 'object') continue;
      const normalized = {};
      if (typeof raw.failOn === 'string') {
        normalized.failOn = raw.failOn.toLowerCase() === 'none' ? 'none' : parseSeverity(raw.failOn) || 'high';
      }
      if (typeof raw.severity === 'string') {
        normalized.minSeverity = parseSeverity(raw.severity) || 'info';
      }
      if (Array.isArray(raw.includeRules)) {
        normalized.includeRules = raw.includeRules.map(String);
      }
      if (Array.isArray(raw.excludeRules)) {
        normalized.excludeRules = raw.excludeRules.map(String);
      }
      if (Array.isArray(raw.ignore)) {
        normalized.ignore = raw.ignore.map(String);
      }
      if (typeof raw.ai === 'boolean') normalized.ai = raw.ai;
      if (typeof raw.aiModel === 'string') normalized.aiModel = raw.aiModel;
      if (Number.isInteger(raw.aiMaxFiles)) normalized.aiMaxFiles = raw.aiMaxFiles;
      if (typeof raw.aiProxy === 'string') normalized.aiProxy = raw.aiProxy;
      return normalized;
    } catch {
      return {};
    }
  }
  return {};
}
