const RULE_ID = 'insecure-cookies-and-cors';
const RULE_NAME = 'Insecure Cookies & Dynamic CORS Reflection';

const CODE_EXT_RE = /\.(?:t|j|mt|mj)sx?$/i;
const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|fixtures?)\/|\.(?:test|spec)\./i;
const BUILD_PATH_RE = /^(?:dist|build|out|\.next|public)\//i;

const COOKIE_CALL_RE = /(?:cookies\(\)\.set|res\.cookie|reply\.setCookie)\s*\(\s*['"`]([^'"`]*(?:session|token|auth|jwt|sid|refresh)[^'"`]*)['"`]\s*,[\s\S]{0,280}?\)/gi;
const DYNAMIC_CORS_RE = /['"`]Access-Control-Allow-Origin['"`]\s*(?::|,)\s*(?:req\.headers\.origin|req\.headers\[['"`]origin['"`]\]|request\.headers\.get\(\s*['"`]origin['"`]\s*\))/gi;
const EXPRESS_WILDCARD_CORS_RE = /(?<!`)\bcors\s*\(\s*\{\s*[^}]*origin\s*:\s*(?:true|['"`]\*['"`])\s*(?:,[^}]*credentials\s*:\s*true)?[^}]*\}\s*\)(?!`)/gi;

function lineAt(content, index) {
  if (index <= 0) return 1;
  return content.slice(0, index).split('\n').length;
}

/** @type {import('../core/types.js').Rule} */
export const insecureCookiesAndCorsRule = {
  id: RULE_ID,
  name: RULE_NAME,
  description: 'Detects auth/session cookies missing HttpOnly/Secure/SameSite flags and unsafe dynamic CORS origin reflection.',
  defaultSeverity: 'medium',
  tags: ['cookies', 'cors', 'session'],

  run(ctx) {
    /** @type {import('../core/types.js').Finding[]} */
    const findings = [];

    for (const relPath of ctx.files) {
      if (!CODE_EXT_RE.test(relPath) || TEST_PATH_RE.test(relPath) || BUILD_PATH_RE.test(relPath)) continue;
      const content = ctx.readText(relPath);
      if (!content) continue;

      COOKIE_CALL_RE.lastIndex = 0;
      let cm;
      while ((cm = COOKIE_CALL_RE.exec(content)) !== null) {
        const cookieName = cm[1];
        const callBlock = cm[0];
        const missing = [];
        if (/httpOnly\s*:\s*false/i.test(callBlock) || !/httpOnly\s*:\s*true/i.test(callBlock)) {
          missing.push('`httpOnly: true`');
        }
        if (/secure\s*:\s*false/i.test(callBlock) || !/\bsecure\s*:/i.test(callBlock)) {
          missing.push('`secure: process.env.NODE_ENV === "production"`');
        }
        if (!/\bsameSite\s*:/i.test(callBlock)) {
          missing.push("`sameSite: 'lax'`");
        }
        if (missing.length > 0) {
          findings.push({
            ruleId: RULE_ID,
            ruleName: RULE_NAME,
            severity: missing.some((m) => m.includes('httpOnly')) ? 'high' : 'medium',
            message: `Auth/session cookie \`${cookieName}\` missing security flags: ${missing.join(', ')}`,
            file: relPath,
            line: lineAt(content, cm.index),
            impact: 'Session cookies without `httpOnly`, `secure`, and `sameSite` can be stolen via XSS, leaked over plain HTTP, or abused in CSRF attacks.',
            recommendation: `Set ${missing.join(', ')} on the \`${cookieName}\` cookie options.`,
            cwe: 'CWE-614',
          });
        }
      }

      DYNAMIC_CORS_RE.lastIndex = 0;
      let dm;
      while ((dm = DYNAMIC_CORS_RE.exec(content)) !== null) {
        findings.push({
          ruleId: RULE_ID,
          ruleName: RULE_NAME,
          severity: 'high',
          message: 'Dynamic CORS reflection sets `Access-Control-Allow-Origin` directly from the request `Origin` header',
          file: relPath,
          line: lineAt(content, dm.index),
          impact: 'Reflecting arbitrary `Origin` headers (especially alongside credentials) lets any malicious website read authenticated responses cross-origin.',
          recommendation: 'Validate `origin` against an explicit `ALLOWED_ORIGINS` allowlist before setting `Access-Control-Allow-Origin`.',
          cwe: 'CWE-942',
        });
      }

      EXPRESS_WILDCARD_CORS_RE.lastIndex = 0;
      let em;
      while ((em = EXPRESS_WILDCARD_CORS_RE.exec(content)) !== null) {
        const hasCreds = /credentials\s*:\s*true/i.test(em[0]);
        findings.push({
          ruleId: RULE_ID,
          ruleName: RULE_NAME,
          severity: hasCreds ? 'high' : 'medium',
          message: hasCreds
            ? 'Permissive `cors({ origin: true, credentials: true })` allows any origin to make credentialed requests'
            : 'Wildcard `cors({ origin: "*" })` configured',
          file: relPath,
          line: lineAt(content, em.index),
          impact: 'Overly broad CORS policies expose backend endpoints to arbitrary third-party web origins.',
          recommendation: 'Pass an explicit array or allowlist validator function to `cors({ origin: [...] })`.',
          cwe: 'CWE-942',
        });
      }
    }

    return findings;
  },
};
