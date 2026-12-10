const RULE_ID = 'missing-security-headers';
const RULE_NAME = 'Missing Security Headers';

const NEXT_CONFIG_FILES = [
  'next.config.ts',
  'next.config.mts',
  'next.config.mjs',
  'next.config.js',
  'next.config.cjs',
];

const RECOMMENDED_HEADERS = [
  {
    key: 'x-content-type-options',
    display: 'X-Content-Type-Options',
    severity: 'medium',
    suggestedValue: 'nosniff',
    impact: 'Without `X-Content-Type-Options: nosniff`, browsers may MIME-sniff responses and execute untrusted content as scripts.',
    cwe: 'CWE-16',
  },
  {
    key: 'x-frame-options',
    display: 'X-Frame-Options',
    altKey: 'content-security-policy',
    altPattern: /frame-ancestors/i,
    severity: 'medium',
    suggestedValue: 'DENY',
    impact: 'Missing `X-Frame-Options` (or CSP `frame-ancestors`) leaves pages vulnerable to clickjacking attacks via hidden iframes.',
    cwe: 'CWE-1021',
  },
  {
    key: 'strict-transport-security',
    display: 'Strict-Transport-Security',
    severity: 'medium',
    suggestedValue: 'max-age=63072000; includeSubDomains; preload',
    impact: 'Without HSTS, first-time or downgraded HTTP requests can be intercepted via SSL-stripping MITM attacks.',
    cwe: 'CWE-319',
  },
  {
    key: 'referrer-policy',
    display: 'Referrer-Policy',
    severity: 'low',
    suggestedValue: 'strict-origin-when-cross-origin',
    impact: 'Default referrer policies can leak sensitive URL paths, tokens, or query parameters to third-party origins.',
    cwe: 'CWE-200',
  },
  {
    key: 'content-security-policy',
    display: 'Content-Security-Policy',
    severity: 'low',
    suggestedValue: "default-src 'self'",
    impact: 'Missing a Content-Security-Policy removes an important defense-in-depth layer against Cross-Site Scripting (XSS) and unauthorized script loads.',
    cwe: 'CWE-693',
  },
];

/**
 * Find 1-based line number of a needle in text.
 * @param {string} content
 * @param {RegExp | string} needle
 * @returns {number}
 */
function findLine(content, needle) {
  const idx = typeof needle === 'string'
    ? content.indexOf(needle)
    : content.search(needle);
  if (idx <= 0) return 1;
  return content.slice(0, idx).split('\n').length;
}

/**
 * Check if package.json declares Next.js.
 * @param {Record<string, any> | null} pkg
 * @returns {boolean}
 */
function isNextProject(pkg) {
  if (!pkg) return false;
  return Boolean(pkg.dependencies?.next || pkg.devDependencies?.next);
}

/**
 * Inspect vercel.json headers and CORS rules.
 * @param {string} content
 * @returns {{ configured: Map<string, string>, hasHeadersBlock: boolean, findings: import('../core/types.js').Finding[] }}
 */
function analyzeVercelJson(content) {
  /** @type {Map<string, string>} */
  const configured = new Map();
  /** @type {import('../core/types.js').Finding[]} */
  const findings = [];

  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch {
    findings.push({
      ruleId: RULE_ID,
      ruleName: RULE_NAME,
      severity: 'medium',
      message: 'Invalid JSON in `vercel.json` prevented security header verification',
      file: 'vercel.json',
      line: 1,
      impact: 'Malformed `vercel.json` will break deployments or silently skip header rules.',
      recommendation: 'Fix the JSON syntax errors in `vercel.json`.',
      cwe: 'CWE-16',
    });
    return { configured, hasHeadersBlock: false, findings };
  }

  const headerBlocks = Array.isArray(parsed?.headers) ? parsed.headers : [];
  const hasHeadersBlock = headerBlocks.length > 0;

  for (const block of headerBlocks) {
    const headers = Array.isArray(block?.headers) ? block.headers : [];
    let allowOrigin = '';
    let allowCredentials = '';

    for (const h of headers) {
      if (!h?.key) continue;
      const keyLower = String(h.key).trim().toLowerCase();
      const val = String(h.value ?? '').trim();
      configured.set(keyLower, val);

      if (keyLower === 'access-control-allow-origin') allowOrigin = val;
      if (keyLower === 'access-control-allow-credentials') allowCredentials = val;
    }

    if (allowOrigin === '*') {
      const isCreds = allowCredentials.toLowerCase() === 'true';
      findings.push({
        ruleId: RULE_ID,
        ruleName: RULE_NAME,
        severity: isCreds ? 'high' : 'medium',
        message: isCreds
          ? 'Wildcard CORS (`Access-Control-Allow-Origin: *`) paired with `Allow-Credentials: true` in `vercel.json`'
          : `Overly permissive wildcard CORS (\`Access-Control-Allow-Origin: *\`) configured on \`${block.source || 'routes'}\` in \`vercel.json\``,
        file: 'vercel.json',
        line: findLine(content, 'Access-Control-Allow-Origin'),
        impact: 'Wildcard CORS allows any third-party website to read responses from your endpoints.',
        recommendation: 'Restrict `Access-Control-Allow-Origin` to your explicit trusted origin(s) instead of `*`.',
        cwe: 'CWE-942',
      });
    }
  }

  return { configured, hasHeadersBlock, findings };
}

/**
 * Inspect next.config.* for headers() and poweredByHeader.
 * @param {string} file
 * @param {string} content
 * @returns {{ configured: Map<string, string>, hasHeadersBlock: boolean, findings: import('../core/types.js').Finding[] }}
 */
function analyzeNextConfig(file, content) {
  /** @type {Map<string, string>} */
  const configured = new Map();
  /** @type {import('../core/types.js').Finding[]} */
  const findings = [];

  const hasHeadersBlock = /\bheaders\s*\(\s*\)|headers\s*:\s*async|\basync\s+headers\b/.test(content);

  // Extract key/value pairs inside next.config headers(), matching each quote delimiter safely
  const keyRegex = /key\s*:\s*(['"`])([A-Za-z0-9-]+)\1\s*,\s*value\s*:\s*(['"`])((?:\\.|(?!\3)[^\\])*)\3/g;
  let m;
  while ((m = keyRegex.exec(content)) !== null) {
    configured.set(m[2].trim().toLowerCase(), m[4].trim());
  }

  // Fallback key-only detection for dynamic values (e.g. template literals / variables)
  for (const h of RECOMMENDED_HEADERS) {
    if (!configured.has(h.key)) {
      const re = new RegExp(`['"\`]${h.display}['"\`]`, 'i');
      if (re.test(content)) {
        configured.set(h.key, '(dynamic)');
      }
    }
  }

  if (configured.get('access-control-allow-origin') === '*') {
    findings.push({
      ruleId: RULE_ID,
      ruleName: RULE_NAME,
      severity: 'medium',
      message: `Wildcard CORS (\`Access-Control-Allow-Origin: *\`) in \`${file}\``,
      file,
      line: findLine(content, /Access-Control-Allow-Origin/i),
      impact: 'Wildcard CORS allows arbitrary external origins to read responses from your app or API.',
      recommendation: 'Replace `*` with a specific allowlisted origin.',
      cwe: 'CWE-942',
    });
  }

  if (!/poweredByHeader\s*:\s*false/.test(content)) {
    findings.push({
      ruleId: RULE_ID,
      ruleName: RULE_NAME,
      severity: 'info',
      message: `\`poweredByHeader: false\` is not set in \`${file}\``,
      file,
      line: 1,
      impact: 'Next.js sends `X-Powered-By: Next.js` by default, aiding automated framework fingerprinting.',
      recommendation: `Add \`poweredByHeader: false\` to your Next.js config in \`${file}\`.`,
      cwe: 'CWE-200',
    });
  }

  return { configured, hasHeadersBlock, findings };
}

/** @type {import('../core/types.js').Rule} */
export const missingSecurityHeadersRule = {
  id: RULE_ID,
  name: RULE_NAME,
  description: 'Checks vercel.json and next.config.* for missing HTTP security headers and unsafe wildcard CORS.',
  defaultSeverity: 'medium',
  tags: ['headers', 'vercel', 'nextjs', 'cors'],

  run(ctx) {
    /** @type {import('../core/types.js').Finding[]} */
    const findings = [];
    const configured = new Map();

    const hasVercel = ctx.exists('vercel.json');
    const nextConfigFile = NEXT_CONFIG_FILES.find((f) => ctx.exists(f)) || null;
    const isNext = isNextProject(ctx.packageJson);

    if (!hasVercel && !nextConfigFile && !isNext) {
      return findings;
    }

    let hasAnyHeaderConfig = false;
    let primaryConfigFile = nextConfigFile || (hasVercel ? 'vercel.json' : 'package.json');

    if (hasVercel) {
      const content = ctx.readText('vercel.json');
      if (content !== null) {
        const res = analyzeVercelJson(content);
        findings.push(...res.findings);
        if (res.hasHeadersBlock) hasAnyHeaderConfig = true;
        for (const [k, v] of res.configured) configured.set(k, v);
      }
    }

    if (nextConfigFile) {
      const content = ctx.readText(nextConfigFile);
      if (content !== null) {
        const res = analyzeNextConfig(nextConfigFile, content);
        findings.push(...res.findings);
        if (res.hasHeadersBlock) hasAnyHeaderConfig = true;
        for (const [k, v] of res.configured) configured.set(k, v);
      }
    }

    if (!hasAnyHeaderConfig) {
      findings.push({
        ruleId: RULE_ID,
        ruleName: RULE_NAME,
        severity: 'high',
        message: `No HTTP security headers configured in \`${primaryConfigFile}\``,
        file: primaryConfigFile,
        line: 1,
        impact: 'Deploying without security headers leaves your app exposed to clickjacking, MIME-sniffing, and downgrade attacks.',
        recommendation:
          hasVercel
            ? 'Add a `headers` array to `vercel.json` setting `X-Content-Type-Options`, `X-Frame-Options`, `Strict-Transport-Security`, and `Referrer-Policy`.'
            : 'Add an `async headers()` function to `next.config` (or a `vercel.json` `headers` block) with standard security headers.',
        cwe: 'CWE-693',
      });
      return findings;
    }

    for (const header of RECOMMENDED_HEADERS) {
      if (configured.has(header.key)) continue;
      if (header.altKey && header.altPattern) {
        const altVal = configured.get(header.altKey);
        if (altVal && header.altPattern.test(altVal)) continue;
      }

      findings.push({
        ruleId: RULE_ID,
        ruleName: RULE_NAME,
        severity: header.severity,
        message: `Missing \`${header.display}\` security header in \`${primaryConfigFile}\``,
        file: primaryConfigFile,
        line: 1,
        impact: header.impact,
        recommendation: `Configure \`${header.display}: ${header.suggestedValue}\` in \`${primaryConfigFile}\`.`,
        cwe: header.cwe,
      });
    }

    return findings;
  },
};
