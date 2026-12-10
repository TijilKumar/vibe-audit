const RULE_ID = 'unprotected-api-routes';
const RULE_NAME = 'Open /api/* Routes Without Auth or CSRF Checks';

const NEXT_APP_API_RE = /^(?:src\/)?app\/api\/(?:.+\/)?route\.(?:t|j|mt|mj)sx?$/i;
const NEXT_PAGES_API_RE = /^(?:src\/)?pages\/api\/.+\.(?:t|j)sx?$/i;
const SVELTE_API_RE = /^src\/routes\/api\/(?:.+\/)?\+server\.(?:t|j)s$/i;
const GENERIC_API_RE = /^(?:src\/)?(?:api|routes\/api)\/.+\.(?:t|j|mt|mj)s$/i;

const EXEMPT_ROUTE_RE =
  /\/api\/(?:.*\/)?(?:health|healthz|ready|readyz|ping|status|version|vapid-key|public-key|auth\/(?:\[\.\.\.[^\]]+\]|login|login-init|signin|signup|register|logout|signout|challenge|callback|oauth|refresh|forgot-password|reset-password|verify|csrf)|trpc\/\[\.\.\.[^\]]+\])(?:\.[tj]sx?|\/|$)/i;
const WEBHOOK_ROUTE_RE = /\/api\/.*webhook/i;

const AUTH_PATTERNS = [
  /\bgetServerSession\b/,
  /\bgetSession\b/,
  /\bcurrentUser\b/,
  /\bgetCurrentUser\b/,
  /\bgetAuth\b/,
  /\brequireAuth\b/,
  /\bwithAuth\b/,
  /\bwithApiAuthRequired\b/,
  /\bprotectedProcedure\b/,
  /\bvalidateRequest\b/,
  /\bverifyIdToken\b/,
  /\bverifyJwt\b/,
  /\bjwt\.verify\b/,
  /\bjwtVerify\b/,
  /\bgetToken\b/,
  /\b(?:require|get|verify|validate|check|assert|authenticate|extract|resolve|parse)(?:Auth|Session|User|Admin|Caller|Token|Jwt|Identity)[A-Za-z0-9_]*\s*\(/i,
  /\b(?:authenticate|authorize|isAuthenticated|ensureAuth|protectRoute)\s*\(/i,
  /\b(?:req|request|ctx|context)\.(?:user|session|auth|userId|accountId)\b/,
  /\.auth\.getUser\s*\(/,
  /\bauth\s*\(\s*(?:req|request)?\s*\)/,
  /headers(?:\.get)?\(\s*['"`](?:authorization|x-api-key|x-cron-secret|x-admin-key|x-admin-secret)['"`]\s*\)/i,
  /req\.headers\[['"`](?:authorization|x-api-key|x-admin-key)['"`]\]/i,
  /req\.headers\.authorization\b/i,
  /\bCRON_SECRET\b/,
  /\bADMIN_SECRET\b/,
  /\btimingSafeEqual\b/,
];

const WEBHOOK_SIG_PATTERNS = [
  /constructEvent\b/,
  /verifyWebhook\b/,
  /\bsvix\b/i,
  /stripe-signature/i,
  /x-hub-signature/i,
  /x-signature/i,
  /createHmac\b/,
  /timingSafeEqual\b/,
];

const COOKIE_SESSION_PATTERNS = [
  /\bgetServerSession\b/,
  /\bgetSession\b/,
  /\.auth\.getUser\s*\(/,
  /\bcookies\s*\(/,
  /req\.cookies\b/,
  /request\.cookies\b/,
  /\bcreateRouteHandlerClient\b/,
  /\bcreateServerClient\b/,
];

const CSRF_OR_ORIGIN_PATTERNS = [
  /headers(?:\.get)?\(\s*['"`](?:origin|referer|x-csrf-token|x-xsrf-token|sec-fetch-site)['"`]\s*\)/i,
  /req\.headers\[['"`](?:origin|referer|x-csrf-token|x-xsrf-token)['"`]\]/i,
  /req\.headers\.(?:origin|referer)\b/i,
  /\bverifyCsrf\b/i,
  /\bcheckOrigin\b/i,
  /\bcsrfToken\b/i,
  /\bcsrfProtect\b/i,
];

const MUTATING_METHOD_PATTERNS = [
  /export\s+(?:async\s+)?function\s+(POST|PUT|PATCH|DELETE)\b/g,
  /export\s+const\s+(POST|PUT|PATCH|DELETE)\s*=/g,
  /\b(?:router|app)\.(post|put|patch|delete)\s*\(/gi,
  /req\.method\s*={2,3}\s*['"`](POST|PUT|PATCH|DELETE)['"`]/gi,
];

const READ_METHOD_PATTERNS = [
  /export\s+(?:async\s+)?function\s+GET\b/,
  /export\s+const\s+GET\s*=/,
  /\b(?:router|app)\.get\s*\(/i,
  /export\s+default\s+(?:async\s+)?function\b/,
];

/**
 * Check if path is an API route handler.
 * @param {string} relPath
 * @returns {boolean}
 */
function isApiRouteFile(relPath) {
  if (/\.(?:test|spec)\.[tj]sx?$/i.test(relPath)) return false;
  if (/\/_[^/]+\.[tj]sx?$/i.test(relPath)) return false;
  return (
    NEXT_APP_API_RE.test(relPath) ||
    NEXT_PAGES_API_RE.test(relPath) ||
    SVELTE_API_RE.test(relPath) ||
    GENERIC_API_RE.test(relPath)
  );
}

/**
 * Find mutating HTTP methods declared in a file.
 * @param {string} content
 * @returns {{ methods: string[], firstLine: number }}
 */
function findMutatingMethods(content) {
  const methods = new Set();
  let firstIdx = -1;

  for (const re of MUTATING_METHOD_PATTERNS) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(content)) !== null) {
      methods.add(m[1].toUpperCase());
      if (firstIdx === -1 || m.index < firstIdx) {
        firstIdx = m.index;
      }
    }
  }

  const firstLine = firstIdx >= 0 ? content.slice(0, firstIdx).split('\n').length : 1;
  return { methods: [...methods], firstLine };
}

/**
 * Find 1-based line number for first handler export.
 * @param {string} content
 * @returns {number}
 */
function findFirstHandlerLine(content) {
  for (const re of READ_METHOD_PATTERNS) {
    const idx = content.search(re);
    if (idx >= 0) {
      return content.slice(0, idx).split('\n').length;
    }
  }
  return 1;
}

/** @type {import('../core/types.js').Rule} */
export const unprotectedApiRoutesRule = {
  id: RULE_ID,
  name: RULE_NAME,
  description: 'Detects /api/* route handlers missing authentication, webhook signature verification, or CSRF/Origin checks.',
  defaultSeverity: 'high',
  tags: ['api', 'auth', 'csrf', 'nextjs'],

  run(ctx) {
    /** @type {import('../core/types.js').Finding[]} */
    const findings = [];

    for (const relPath of ctx.files) {
      if (!isApiRouteFile(relPath)) continue;
      if (EXEMPT_ROUTE_RE.test(`/${relPath}`)) continue;

      const content = ctx.readText(relPath);
      if (!content) continue;

      const hasExportedHandler =
        MUTATING_METHOD_PATTERNS.some((re) => {
          re.lastIndex = 0;
          return re.test(content);
        }) || READ_METHOD_PATTERNS.some((re) => re.test(content));

      if (!hasExportedHandler) continue;

      const { methods: mutatingMethods, firstLine: mutatingLine } = findMutatingMethods(content);
      const isWebhook = WEBHOOK_ROUTE_RE.test(`/${relPath}`);

      if (isWebhook) {
        const hasSigCheck = WEBHOOK_SIG_PATTERNS.some((re) => re.test(content));
        if (!hasSigCheck) {
          findings.push({
            ruleId: RULE_ID,
            ruleName: RULE_NAME,
            severity: 'high',
            message: `Webhook route \`${relPath}\` lacks cryptographic signature verification`,
            file: relPath,
            line: mutatingMethods.length ? mutatingLine : findFirstHandlerLine(content),
            impact: 'Unverified webhook endpoints allow attackers to forge payment, auth, or provisioning events.',
            recommendation: 'Verify the provider webhook HMAC/signature header (e.g. `stripe.webhooks.constructEvent` or `crypto.timingSafeEqual`) against the raw request body.',
            cwe: 'CWE-345',
          });
        }
        continue;
      }

      const hasAuth = AUTH_PATTERNS.some((re) => re.test(content));

      if (!hasAuth) {
        const isMutating = mutatingMethods.length > 0;
        const methodLabel = isMutating ? mutatingMethods.join('/') : 'GET';
        findings.push({
          ruleId: RULE_ID,
          ruleName: RULE_NAME,
          severity: isMutating ? 'high' : 'medium',
          message: `API route \`${relPath}\` (${methodLabel}) has no detectable authentication check`,
          file: relPath,
          line: isMutating ? mutatingLine : findFirstHandlerLine(content),
          impact: isMutating
            ? 'Unauthenticated state-changing `/api/*` routes allow anyone on the internet to mutate data, trigger costly actions, or abuse backend privileges (even if middleware exists, route-level checks prevent middleware-bypass bugs).'
            : 'Unauthenticated `/api/*` read routes can expose private user/tenant records or internal data.',
          recommendation: 'Verify the caller session/token inside the route handler (e.g. `getServerSession()`, `supabase.auth.getUser()`, or Bearer token verification) and return `401 Unauthorized` when missing.',
          cwe: 'CWE-306',
        });
        continue;
      }

      // If route performs state mutations and relies on cookie/session auth without Bearer token, check for CSRF/Origin validation
      if (mutatingMethods.length > 0) {
        const usesCookieAuth = COOKIE_SESSION_PATTERNS.some((re) => re.test(content));
        const usesBearerAuth = /headers(?:\.get)?\(\s*['"`]authorization['"`]\s*\)|req\.headers\.authorization\b/i.test(content);
        const hasCsrfOrOrigin = CSRF_OR_ORIGIN_PATTERNS.some((re) => re.test(content));

        if (usesCookieAuth && !usesBearerAuth && !hasCsrfOrOrigin) {
          findings.push({
            ruleId: RULE_ID,
            ruleName: RULE_NAME,
            severity: 'medium',
            message: `Cookie-authenticated mutation route \`${relPath}\` (${mutatingMethods.join('/')}) lacks Origin/CSRF validation`,
            file: relPath,
            line: mutatingLine,
            impact: 'State-changing API routes authenticated via cookies without an Origin/Referer or CSRF token check may be vulnerable to Cross-Site Request Forgery.',
            recommendation: 'Validate the `Origin` header against your allowed host or enforce a CSRF token (e.g. double-submit cookie or custom header) on POST/PUT/PATCH/DELETE requests.',
            cwe: 'CWE-352',
          });
        }
      }
    }

    return findings;
  },
};
