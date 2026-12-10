/**
 * Redact sensitive tokens and credentials so terminal and CI logs never re-leak secrets.
 */

/**
 * Mask the middle of a secret string, preserving short prefix/suffix for identification.
 * @param {string} secret
 * @returns {string}
 */
export function redactSecret(secret) {
  if (!secret || typeof secret !== 'string') return '[REDACTED]';
  const trimmed = secret.trim();
  if (trimmed.length <= 10) {
    return `${trimmed.slice(0, 2)}***`;
  }
  const prefixLen = Math.min(8, Math.max(4, Math.floor(trimmed.length * 0.2)));
  const suffixLen = 4;
  if (prefixLen + suffixLen >= trimmed.length) {
    return `${trimmed.slice(0, 3)}***${trimmed.slice(-2)}`;
  }
  return `${trimmed.slice(0, prefixLen)}...${trimmed.slice(-suffixLen)}`;
}

/**
 * Redact known secret patterns inside a single source line for safe snippet display.
 * @param {string} line
 * @param {string} [matchedSecret]
 * @returns {string}
 */
export function redactLine(line, matchedSecret) {
  if (!line) return '';
  let out = line.trim();
  if (matchedSecret && out.includes(matchedSecret)) {
    out = out.split(matchedSecret).join(redactSecret(matchedSecret));
  }
  if (out.length > 140) {
    out = `${out.slice(0, 137)}...`;
  }
  return out;
}
